"""Sign-in: the gate, restart-safe tokens and the admin's taps (plan v16.3 §1.3, §1.4, §1.7, §1.8).

Everything here runs on the worker's event loop. One ``asyncio.Lock`` (the sign-in lock) covers every
password sign-in, every tap, every token write and every credential change, so none of them interleave.

What leaves for GE, and when:
- the **automatic** path (start, a refused refresh token, a credential change): at most one password sign-in
  through the gate; it stops at GE's two-step redirect (the guard refuses ``/account/*``) and never asks for a
  code;
- **Send code** (``mfa_send``): a password sign-in with the chooser permit armed, the chooser GET, A, then B;
  or, on a live attempt, A and B only;
- **Sign in** (``mfa_verify``): one code POST, then (after the hook has answered) the token exchange;
- **Accept** (``accept``): the one terms or consent POST of the paused attempt.

Every debit is committed to the local store before the request it pays for. Codes, passwords and tokens are
never logged, stored locally or returned.
"""
import asyncio
import datetime
import hashlib
import hmac
import json
import logging
import re
import secrets as _rand
import time

import aiohttp
from yarl import URL

from bdh_sdk import appliances as ap
from bdh_sdk import secrets as _vault
from bdh_sdk import settings as _settings
from gehomesdk.clients import async_login_flows as _flows
from gehomesdk.clients.async_login_flows import _handle_response, async_exchange_authorization_code
from gehomesdk.clients.const import LOGIN_URL, OAUTH2_CLIENT_ID, OAUTH2_REDIRECT_URI
from gehomesdk.clients.smart_hq_login import GeLoginResult
from gehomesdk.exception import GeAuthFailedError, GeAuthMfaRequiredError, GeGeneralServerError

from . import guard

log = logging.getLogger(__name__)

APP = "smarthq"
ACC = "https://" + guard.ACCOUNTS[1]
REGION = "US"

CHALLENGE_S = 600          # a challenge lives 10 min (§1.7.2)
ATTEMPT_S = 600            # GE's code validity, assumed (§1.8.1)
EPISODE_SENDS, DAY_SENDS = 3, 6
EPISODE_CODES, DAY_CODES = 2, 4
RESEND_S = 60
PASSWORDS_DAY, PASSWORD_GAP_S = 3, 600
DAY = 86400
HOLD_TOO_MANY_S = 900
HOLD_LOCKED_S = 3600
BUSY_DEFAULT_S, BUSY_MAX_S = 300, 21600
BACKOFF_S = (900, 1800, 3600, 21600)
ROTATE_RETRY_S = 5         # first retry of an unsaved rotated token (doubling to 5 min)
UNSAVED_ERROR_S = 600      # after 10 min of failed writes the account card shows an error (lead ruling b)
SAVE_S = 600               # save_until: 10 min after the code was taken
FINISH_POLL_S = 30         # the token exchange retries once within 30 s of the callback
EXCHANGE_TIMEOUT_S = 10
SAVE_LOST_GIVE_UP_S = 3600  # save_lost: how long the background writer keeps trying before plain signed_out
# save_lost on the wire (ux.md v5.12, review r4 item 2): SDK 0.68.0 has no save_lost code, so it is needs_mfa +
# mfa_reason signed_out + this last_error, with no challenge. Ordinary signed_out has an empty last_error.
SAVE_LOST_ERROR = "save_failed"
TAP_VAULT_WAIT_S = 2       # a tap waits this long behind a lock holder's vault RPC, then answers error (r11 item 1)
TAP_LOCK_TICK_S = 0.05
# The time fence (review r13 item 1, #592 ruling 8080911406). A fenced secrets.set the SDK gave up on can still
# commit later: the hub runs it in a daphne worker thread that a client disconnect doesn't stop
# (broker/views.py:110), its transaction waits on the install-row lock with no timeout
# (broker/rpc.py:168-169, 283-291) and the default database has no statement_timeout or lock_timeout
# (BlackDiamondHub/settings.py:271-282; the pool's 10 s timeout, :267, bounds only getting a connection).
# So the hub has no hard limit and this is the conservative bound: a vault read shows a token write as absent
# only if the read started at least this long after that write was sent. Persisted as account["write_fence"]
# (wall time) before each write, so it also covers a write in flight when the process died.
WRITE_FENCE_S = 120
SETTLE_WAIT_S = 60         # after the fence, a password sign-in waits for the next poll's vault read (r15)

PUSHED = {"bad_credentials", "needs_terms", "needs_consent", "mfa_unsupported", "refused"}
NO_AUTO = {"needs_mfa", "mfa_locked", "bad_credentials", "mfa_unsupported"}


class Unavailable(Exception):
    """The hub can't fence token writes (an older hub): the connector stops before any GE request."""


class TapAbandoned(Exception):
    """The hook already answered this tap (it timed out) before its next GE request left."""


class CredsChanging(Exception):
    """The Settings save moved under three consecutive reads; try again at the next poll."""


def consistent_creds(read_password, read_email, tries=3):
    """(email, password, cred_rev) from one Settings save. The email and the password record are separate
    reads, so a save between them could pair one save's email with another's password: read the password
    record, the email, then the record again, and accept only when ``cred_rev`` didn't move (§1.4)."""
    for _ in range(tries):
        rec = read_password()
        email = read_email()
        again = read_password()
        if (rec.cred_rev or "") == (again.cred_rev or "") and (rec.value or "") == (again.value or ""):
            return (email or "").strip(), again.value or "", again.cred_rev or ""
    raise CredsChanging("credentials changed during the read")


class Vault:
    """The hub side: the account's credentials and the session record. Blocking (broker RPCs)."""

    def creds(self):
        def email():
            with _settings.strict(time.monotonic() + 10):
                return _settings.app_setting(APP, "email", "")
        return consistent_creds(lambda: _vault.get_record("password", app=APP), email)

    def record(self, name):
        return _vault.get_record(name, app=APP)

    def write(self, name, value, rev, cred_rev):
        return _vault.set(name, value, app=APP, rev=rev, cred_rev=cred_rev)


_LOCK_RE = re.compile(r"[a-z_]+|status \d{3}|A [A-Za-z]+")


def _lock_reason(locked):
    """An attempt's lock reason for a log line: the guard's fixed reasons only, else "other"."""
    if not locked:
        return "-"
    return locked if _LOCK_RE.fullmatch(locked) else "other"


def mask_email(email):
    """``s•••@gmail.com`` (ux.md §3)."""
    local, at, domain = (email or "").partition("@")
    if not at or not local:
        return ""
    return local[0] + "•••@" + domain


def fingerprint(key, token):
    return hmac.new(key.encode(), token.encode(), hashlib.sha256).hexdigest()


_EMAIL_RE = (r'^\s*(\w+(?:(?:-\w+)|(?:\.\w+)|(?:\+\w+))*\@'
             r'[A-Za-z0-9]+(?:(?:\.|-)[A-Za-z0-9]+)*\.[A-Za-z0-9][A-Za-z0-9]+)\s*$')


async def password_login(session, permits, email, password, region=REGION):
    """gehomesdk's ``GeSmartHqLogin.async_login`` (pinned 2026.x), with one change: the authorize request
    carries our own ``state`` (the permits' one), so the guard can tie the callback to this attempt. The
    redirect walk and the code exchange are the library's own."""
    _flows.set_login_cookie(session, region)
    params = {"client_id": OAUTH2_CLIENT_ID, "response_type": "code", "access_type": "offline",
              "redirect_uri": OAUTH2_REDIRECT_URI, "state": permits.oauth_state}
    async with session.get(f"{LOGIN_URL}/oauth2/auth", params=params,
                           timeout=_flows.LOGIN_REQUEST_TIMEOUT) as resp:
        if 400 <= resp.status < 500:
            raise GeAuthFailedError(await resp.text())
        if resp.status >= 500:
            raise GeGeneralServerError(await resp.text())
        page = await resp.text()
    post = _flows.extract_form_inputs(page, "frmsignin")
    post["username"] = re.sub(_EMAIL_RE, r"\1", email)
    post["password"] = password
    async with session.post(f"{LOGIN_URL}/oauth2/g_authenticate", data=post, allow_redirects=False,
                            timeout=_flows.LOGIN_REQUEST_TIMEOUT) as resp:
        if 400 <= resp.status < 500:
            raise GeAuthFailedError(f"Login failed ({resp.status})")
        if resp.status >= 500:
            raise GeGeneralServerError(f"Server error ({resp.status})")
        try:
            code = await _handle_response(session, resp)
        except GeAuthMfaRequiredError:
            return GeLoginResult(mfa_required=True)
        if not permits.bound_code(code):
            # The library's walk produced a code that isn't the one the guard passed on the latest reply.
            permits.lock("callback")
            raise guard.Refused("callback", "POST", guard.ACCOUNTS[1], "/oauth2/g_authenticate", detail="unbound")
    return GeLoginResult(token=await async_exchange_authorization_code(session, code))


class Attempt:
    """One password sign-in and its cookie jar: live in the code stage, or paused on terms or consent."""

    def __init__(self, session, log_, permits, cred_gen, mono):
        self.id = _rand.token_hex(8)
        self.session, self.log, self.permits = session, log_, permits
        self.cred_gen = cred_gen
        self.created = mono
        self.stage = "send"        # send | code | paused
        self.code_at = None        # monotonic: when B left (the code's 10 minutes start here)
        self.purpose = ""          # terms | consent while paused

    async def close(self):
        try:
            await self.session.close()
        except Exception:
            pass


class Account:
    def __init__(self, store, vault=None, *, session_kw=None, mono=time.monotonic, wall=time.time,
                 on_token=None, on_signed_out=None, notify=None, machines=None):
        self.store = store
        self.vault = vault or Vault()
        self.session_kw = dict(session_kw or {})
        self.mono, self.wall = mono, wall
        self.on_token = on_token            # async (refresh_token) -> None: (re)start the client
        self.on_signed_out = on_signed_out  # async () -> None: stop the client
        self.notify = notify                # (reason, occurrence_id, cred_mac, retry_at) -> None: one push
        self.machines = machines or (lambda: ())
        self.lock = asyncio.Lock()
        self.cred_gen = 0
        self.email = self.password = ""
        self.cred_mac = ""
        self.token = None                   # the current refresh token, memory only
        self.attempt = None
        self.challenges = {}                # id -> {step, purpose, stage, cred_rev, cred_gen, attempt, expires}
        self.step = 0                       # bumped by every tap: a tap consumes every challenge of its step
        self.finish_task = None
        self.finish_id = None
        self.inherited_marker = False       # the pending marker predates this process (a restart): R11-1 push
        self.vault_busy = 0                 # a vault RPC made while holding the lock is in flight (review r11)
        self._last_write_unknown = False    # the last token write failed in transit (it may have landed)
        # Some token write made while the pending marker was on disk failed in transit, so it may have landed
        # (review r12): from then on only the vault (recovery) may clear that marker; a later refusal or an
        # unreadable check settles only the later write.
        self._marker_maybe_landed = False
        self.unavailable = False
        self.last_expiry_signin = None      # §1.7.2: one fresh attempt per 10 min after an expired tap
        self.tasks = set()
        self.started = False                # the first credential read succeeded
        self.retry_auto = False             # the last automatic sign-in failed transiently: retry when due
        self.retry_reason, self.retry_allow = None, None   # the deferred automatic sign-in's reason and states
        self.retry_resume = None            # "resume" or ("resume", reason): read the session record again
        #                                     (a failed read, or a write fence still open: review r14 item 1)
        self.signin_unsaved = None          # (token, cred_rev, cred_gen): an automatic sign-in's unsaved token
        self.session_access = None          # (refresh, access, expiry) from GE's last grant: memory only
        self.unsaved = None                 # a rotated refresh token whose vault write hasn't landed
        self.unsaved_since = None           # monotonic: when that write first failed
        self.expired_out = False            # save_lost: the background writer owns recovery (review r4 item 2)
        self.expired_since = None           # monotonic: when save_lost began
        self.unsaved_expired = False        # the in-memory access token ran out while it was unsaved
        self.saved = asyncio.Event()        # set when nothing is unsaved
        self.saved.set()
        self.retry_task = None
        self.tapping = False                # a tap holds the lock: reads issue no challenge (review round 2, 3)
        self.tap = None                     # the hook's dispatch tracker for that tap (lead ruling Q3 i)

    # -- persisted account fields ----------------------------------------------------------------------
    @property
    def acct(self):
        return self.store.data["account"]

    def _set(self, also=None, **kw):
        def mut(d):
            d["account"].update(kw)
            if also is not None:
                also(d)
        self.store.commit(mut)

    def _episode(self):
        return self.acct.get("episode") or {"sends": 0, "codes": 0, "resend_at": 0}

    def _new_episode(self, d):
        d["account"]["episode"] = {"sends": 0, "codes": 0, "resend_at": 0}

    def state(self):
        return self.acct.get("state") or "starting"

    def fence(self):
        """The durable account fence for alerts (§4.4): the epoch of the current credentials, persisted
        and new on every credential change; None until this process has read the credentials."""
        if not self.started or self.unavailable:
            return None
        return self.acct.get("epoch") or None

    def _enter(self, state, *, reason="", by_tap=False, last_error="", retry_at=None, extra=None, also=None):
        """Enter a state. A state entered without a tap is a new occurrence and pushes once (§1.3, §4.1.3);
        one an admin's tap caused keeps the current occurrence and sends nothing. ``extra``: more account
        fields that must land in the same write (review r6 item 1); ``also``: other store changes for that
        write. Entering ok retires every MFA challenge and attempt (review r11 item 4): a tap drawn before it
        is stale and reaches nothing."""
        if state == "ok":
            self._retire_mfa()
        cur = self.acct
        new_occ = not by_tap and (cur.get("state") != state or cur.get("mfa_reason", "") != reason)
        occ = _rand.token_hex(8) if new_occ else cur.get("occurrence_id") or _rand.token_hex(8)
        push = new_occ and (state in PUSHED or (state == "needs_mfa" and reason == "signed_out"))
        intent = self._intent("signed_out" if state == "needs_mfa" else state, occ, retry_at) if push else None
        fields = dict(extra or {})
        if intent is not None:
            fields["push"] = intent
        self._set(also=also, state=state, mfa_reason=reason, last_error=last_error, retry_at=retry_at,
                  occurrence_id=occ, **fields)
        self._fire(intent)

    def _retire_mfa(self):
        self._drop_challenges()
        att, self.attempt = self.attempt, None
        if att is not None:
            self._spawn(att.close())

    def _commit_ok(self, rev, *, by_tap=True):
        """ok on a saved token, in one write with its record rev, the pending marker's removal, the backoff
        reset and a new episode (review r11 item 3): a restart at any write either still finds the marker (and
        reconciles it) or finds ok."""
        def also(d):
            d["pending"] = None
            d["backoff_step"] = 0
            d["holds"].pop("backoff", None)
            self._new_episode(d)
        self._marker_maybe_landed = False
        self._enter("ok", by_tap=by_tap, extra={"rev": rev, "lost_rev": None}, also=also)

    def _marker_clear(self, fp):
        """The store change that removes this finish's pending marker, for the caller to commit with its
        outcome, or None when it must stay (review r12): it is another finish's (or already gone), or a write
        made under it failed in transit and so may have landed. Only the vault (recovery) settles that."""
        if self._marker_maybe_landed:
            return None
        if (self.store.data.get("pending") or {}).get("fp") != fp:
            return None

        def clear(d):
            if (d.get("pending") or {}).get("fp") == fp:
                d["pending"] = None
        return clear

    # -- the vault and the tap lock (review r11 item 1) ---------------------------------------------------
    # Every vault RPC takes the hub's install-row lock, and a tap holds that row lock while its hook waits for
    # this account's lock. A vault RPC made under the account lock while a tap waits would stall both until
    # the hub's tap timeout. Reads that decide nothing yet (the poll's credential read) run outside the lock;
    # every other vault RPC under it goes through _vcall, and a tap never waits behind one (_tap_lock).
    async def _vcall(self, fn, *args):
        self.vault_busy += 1
        try:
            return await asyncio.to_thread(fn, *args)
        finally:
            self.vault_busy -= 1

    async def _tap_lock(self, mono_deadline):
        """Take the account lock for a tap: "ok" (held), "stale" (the hub's deadline came first) or "error"
        (the holder is in a vault RPC that the hub's row lock, held for this very tap, keeps waiting: nothing
        was sent, and giving up frees the row)."""
        loop = asyncio.get_running_loop()
        acq = asyncio.ensure_future(self.lock.acquire())
        busy_since, why = None, "stale"
        try:
            while True:
                done, _ = await asyncio.wait({acq}, timeout=TAP_LOCK_TICK_S)
                if done:
                    return "ok"
                if self.mono() >= mono_deadline - 1:
                    break
                if self.vault_busy:
                    busy_since = busy_since if busy_since is not None else loop.time()
                    if loop.time() - busy_since >= TAP_VAULT_WAIT_S:
                        why = "error"
                        break
                else:
                    busy_since = None
        except BaseException:
            await self._unacquire(acq)
            raise
        await self._unacquire(acq)
        return why

    async def _unacquire(self, acq):
        acq.cancel()
        try:
            await acq
        except asyncio.CancelledError:
            return
        self.lock.release()   # it was granted as the wait ended

    # -- push intents (review r6 item 2) -----------------------------------------------------------------
    # Every transition that implies a push writes its intent in the same commit as the state. The outbox
    # takes it (outbox.take_push) in the same commit as the queued item, and start() replays one left over,
    # so a restart anywhere in between sends exactly one push: the outbox's key (reason + occurrence) makes
    # a replay of an already-queued or sent intent a no-op.
    def _intent(self, reason, occ, retry_at=None):
        # ``at``: the event's own time, so a replay keeps the 30-minute expiry of the event (review r7).
        return {"reason": reason, "occurrence_id": occ, "cred_mac": self.cred_mac[:12], "retry_at": retry_at,
                "at": self.wall()}

    def _fire(self, intent):
        if intent and self.notify is not None:
            self.notify(intent["reason"], intent["occurrence_id"], intent["cred_mac"], intent.get("retry_at"),
                        at=intent.get("at"))

    def replay_push(self):
        """A push intent committed with its state but not yet taken by the outbox (a restart in between).
        One for other credentials is dropped: that account's problem is gone with it."""
        intent = self.acct.get("push")
        if not intent:
            return
        if intent.get("cred_mac") != self.cred_mac[:12]:
            self._set(push=None)
            return
        self._fire(intent)

    def _hold(self, kind):
        until = self.store.data["holds"].get(kind) or 0
        return until if until > self.wall() else None

    def _set_hold(self, kind, seconds):
        until = self.wall() + seconds

        def mut(d):
            d["holds"][kind] = until
            if kind in ("too_many", "locked"):
                self._new_episode(d)  # a hold ends the episode (§1.8.1)
        self.store.commit(mut)
        return until

    def _session(self, permits):
        return guard.make_session(permits=permits, **self.session_kw)

    def _spawn(self, coro):
        t = asyncio.ensure_future(coro)
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)
        return t

    # -- names -----------------------------------------------------------------------------------------
    def _mac(self, email, password):
        salt = self.store.data["salt"]
        return hmac.new(salt.encode(), (email + "\0" + password).encode(), hashlib.sha256).hexdigest()

    @property
    def record_name(self):
        return "session_" + self.cred_mac[:16]

    # -- start, polling, credential changes --------------------------------------------------------------
    async def start(self):
        """Read the credentials (outside the lock, review r11 item 1), reconcile a pending save, then resume
        from the vault or run the gate. A failed read still settles a finishing left by the last process
        (review r11 item 2); the marker is kept for a read that can check it."""
        try:
            creds, err = await asyncio.to_thread(self.vault.creds), None
        except Exception as exc:
            creds, err = None, exc
        async with self.lock:
            if self.started or self.unavailable:
                return   # another start (the worker's or a poll's) got there first
            if isinstance(err, _vault.Unsupported):
                self.unavailable = True
                self.started = True
                log.warning("hub can't fence token writes; stopped")
                return
            if self.store.data.get("pending"):
                self.inherited_marker = True
            if err is not None:
                # The hub was busy or a save was in flight: poll() starts again in 60 s. No challenge is issued
                # until the credentials are read (account_state answers starting while not started).
                log.info("credential read failed at start: %s", type(err).__name__)
                await self._settle(creds_checked=False)
                return
            email, password, cred_rev = creds
            self.started = True
            self.email, self.password = email, password
            self.cred_mac = self._mac(email, password) if email and password else ""
            if self.acct.get("cred_mac") != self.cred_mac:
                self._reset_for_new_creds(cred_rev)
            elif self.acct.get("cred_rev") != cred_rev:
                self._set(cred_rev=cred_rev)
            if not self.acct.get("epoch"):
                self._set(epoch=_rand.token_hex(8))   # a store from before the fence existed
            self.replay_push()                        # once the fence is known, so the item carries it
            if not self.cred_mac:
                self._enter("starting")
                return
            if self.store.data.get("pending"):
                if await self._settle(creds_checked=True) or self._recovery_owed():
                    return
            await self._resume_or_gate(reason=self.acct.get("mfa_reason") or "first")

    def _snap(self):
        return self.cred_gen, self.acct.get("cred_rev"), self.finish_id

    async def poll(self):
        """The 60 s uncached credential read (§1.4): a new ``cred_rev`` is a save. Also the retry point for
        a start that couldn't read the credentials, for a recovery that was deferred and for a gated sign-in
        that failed transiently.

        The read runs outside the account lock (review r11 item 1: it waits for the hub's install-row lock,
        which a tap holds while it waits for the account lock). What it read is applied under the lock only if
        nothing applied credentials or started a finish meanwhile (review r10 item 1); otherwise it is thrown
        away and the next poll reads again."""
        if self.unavailable:
            return
        if not self.started:
            await self.start()
            return
        snap = self._snap()
        try:
            creds = await asyncio.to_thread(self.vault.creds)
        except _vault.Unsupported:
            return
        except Exception as exc:
            log.info("credential read failed: %s", type(exc).__name__)
            creds = None
        async with self.lock:
            if self.unavailable:
                return
            if creds is None or snap != self._snap():
                if creds is not None:
                    log.info("the account moved during the credential read: reading again at the next poll")
                await self._settle(creds_checked=False)
                return
            email, password, cred_rev = creds
            if cred_rev != self.acct.get("cred_rev"):
                await self._saved(email, password, cred_rev)
            if await self._settle(creds_checked=True) or self._recovery_owed():
                return
            await self._retry_due()

    # -- recovery: one rule for a restart and for a poll (review r11 items 2, 3) ----------------------------
    # A pending marker is written before a tapped sign-in's fenced token write and removed in the same commit
    # as the outcome. Whenever it is on disk with no finish task running (a restart, a finish task that died)
    # recovery is owed: the vault decides, once the current credentials have been read and applied:
    #   - the marked write (or a newer one) is there for these credentials → ok, in one commit;
    #   - it isn't → the marker goes with the outcome, in one commit;
    #   - the vault can't tell yet (a failed read, the record from another save) → held for the next poll.
    # While it is owed nothing signs in, no challenge is issued and every tap is stale. "finishing" without a
    # finish task is always left at once, whether or not recovery can run (the bound: one finish task + one
    # poll; the start path settles it too). The marker names the record, and so the email and password, not
    # the save: a same-value save in between doesn't lose a token that landed.
    def _recovery_owed(self):
        if not self.store.data.get("pending") or self.tapping:
            return False
        if self.finish_task is not None and not self.finish_task.done():
            return False
        return self.token is None or self.state() == "finishing"

    async def _settle(self, creds_checked):
        """Recovery, when owed and the credentials are checked; then finishing without a finish task is left.
        True when the account's state was settled here."""
        if self.tapping or (self.finish_task is not None and not self.finish_task.done()):
            return False
        if creds_checked and self._recovery_owed():
            if await self._recover() in ("ok", "failed"):
                return True
        if self.state() != "finishing":
            return False
        log.info("finishing with no finish task: settling it")
        self.finish_id = None
        self.token = None
        self._enter("needs_mfa", reason=self.acct.get("mfa_reason") or "first", by_tap=True,
                    last_error="finish_failed")
        return True

    async def _marker_verdict(self, marker):
        """The vault on the pending marker: ("ok", token, rev) when the marked write (or a newer one) is there
        for these credentials, ("absent", None, 0) when it certainly isn't, ("unknown", None, 0) when the vault
        can't tell yet (a failed read, a record from another save, a tap or a newer marker in between, or a read
        that a token write sent before it could still overtake: the time fence, review r13 item 1)."""
        started = self.wall()
        try:
            rec = await self._vcall(self.vault.record, marker["name"])
        except _vault.Unsupported:
            self.unavailable = True
            return "unknown", None, 0
        except Exception as exc:
            log.info("session record read failed: %s", type(exc).__name__)
            return "unknown", None, 0
        if not self._record_current(rec) or self.tapping or self.store.data.get("pending") != marker:
            return "unknown", None, 0   # a save landed after these credentials were applied: the next poll
        token = self._token_from(rec)
        rev = rec.rev or 0
        if token and ((rev == marker["rev"] and self._fp_matches(rec.value, marker["fp"])) or rev > marker["rev"]):
            if self._newer_may_land(started, rev):
                log.info("a newer token write may still land: the vault is asked again after the write fence")
                return "unknown", None, 0
            return "ok", token, rev
        if self._fenced(started):
            log.info("a token write may still land: the vault is asked again after the write fence")
            return "unknown", None, 0
        return "absent", None, 0

    def _fenced(self, started):
        """A vault read that started at ``started`` (wall) can't show a token write as absent: a write sent less
        than WRITE_FENCE_S before it may still commit after it (review r13 item 1)."""
        return started < (self.acct.get("write_fence") or 0)

    def _fence_write(self, rev):
        """Before a token write leaves: its latest possible commit and the revision it writes, on disk first (a
        restart keeps both). The fenced revision is the highest one sent while the fence lasts (review r14 item 1)."""
        now = self.wall()
        until = now + WRITE_FENCE_S
        live = (self.acct.get("write_fence") or 0) > now
        top = max(rev, self.acct.get("write_fence_rev") or 0) if live else rev
        if until > (self.acct.get("write_fence") or 0) or top != self.acct.get("write_fence_rev"):
            self._set(write_fence=until, write_fence_rev=top)

    def _newer_may_land(self, started, rev):
        """A token write of a revision above ``rev`` may still commit after a vault read (or a decision) that
        started at ``started`` (wall): a token at ``rev`` isn't final yet and nothing may act as if it were
        (review r14 item 1)."""
        if not self._fenced(started):
            return False
        return self._unconfirmed_rev() > (rev or 0)

    def _unconfirmed_rev(self):
        """The highest token revision sent to the vault whose outcome this account hasn't seen yet, else 0: a
        write whose reply was lost and which no vault read after its fence has settled (review r14 item 1)."""
        top = self.acct.get("write_fence_rev") or 0
        return top if top > self._settled_rev() else 0

    def _settled_rev(self):
        """The newest token revision this account knows the fate of: saved (rev) or refused by GE (dead_rev)."""
        return max(self.acct.get("rev") or 0, self.acct.get("dead_rev") or 0)

    async def _recover(self):
        """The pending marker against the vault: "ok", "failed", "deferred" or "dropped" (another account's)."""
        marker = self.store.data["pending"]
        if marker.get("name") != self.record_name:
            # Written for other credentials (the record name pins the email and password): never used.
            self.store.commit(lambda d: d.__setitem__("pending", None))
            self.inherited_marker = False
            self._marker_maybe_landed = False
            return "dropped"
        verdict, token, rev = await self._marker_verdict(marker)
        if verdict == "unknown":
            return "deferred"
        if verdict == "ok":
            log.info("the tapped sign-in's token was saved: laundry alerts resume")
            self.finish_id = None
            self.token = token
            self.expired_out, self.expired_since = False, None
            self.inherited_marker = False
            self._commit_ok(rev)
            if self.on_token is not None:
                await self.on_token(token)
            return "ok"
        self._marker_maybe_landed = False   # the vault answered: nothing of the marker's landed
        if marker.get("signed_out"):
            # The writer's give-up already sent this marker's signed_out push (review r13 item 2): the marker
            # goes, nothing else, before or after a restart.
            self.token = None
            self.finish_id = None
            self.store.commit(lambda d: d.__setitem__("pending", None))
            self.inherited_marker = False
            return "failed"
        if self.inherited_marker:
            await self._save_failed()   # a restart lost the session (R11-1): one signed_out push
        else:
            # The finish task died in this process (or the writer gave up already); a tap caused it, so no
            # push: back to Send code. A card already on needs_mfa (the finish's own outcome, or the writer's
            # signed-out card with its push sent) keeps its text.
            self.token = None
            self.finish_id = None
            last = (self.acct.get("last_error") or "") if self.state() == "needs_mfa" else "finish_failed"
            self._enter("needs_mfa", reason=self.acct.get("mfa_reason") or "first", by_tap=True,
                        last_error=last, also=lambda d: d.__setitem__("pending", None))
        self.inherited_marker = False
        return "failed"

    def _record_current(self, rec):
        """The vault record was read under the credentials applied now (its cred_rev, when the hub reports one,
        is the one this account runs on): a token from it may be used (review r10 item 1)."""
        rev = getattr(rec, "cred_rev", None)
        return not rev or rev == (self.acct.get("cred_rev") or "")

    async def _retry_due(self):
        """The recovery point, run by every 60 s poll with unchanged credentials (no edit or restart needed,
        §1.4, review round 2 item 5), always under the existing budgets:
        - an automatic sign-in's token whose save failed: write it again (no password POST);
        - a session-record read that failed: read it again;
        - an automatic sign-in that failed transiently or was deferred by a hold or the password budget:
          once the hold has passed and the budgets allow."""
        if self.signin_unsaved is not None:
            await self._retry_signin_save()
            return
        if self.retry_resume is not None and self.token is None and self.cred_mac:
            held, self.retry_resume = self.retry_resume, None
            reason = held[1] if isinstance(held, tuple) else self.acct.get("mfa_reason") or "first"
            await self._resume_or_gate(reason=reason)
            return
        if self.token is None and self.cred_mac and self._unconfirmed_rev() and not self._fenced(self.wall()):
            if await self._settle_unconfirmed():
                return
        if not self.retry_auto or self.token is not None or self.attempt is not None or not self.cred_mac:
            return
        allowed = ("starting", "refused") + tuple(self.retry_allow or ())
        if self.state() not in allowed:
            self.retry_auto = False
            return
        if self.finish_task is not None and not self.finish_task.done():
            return
        if self._hold("busy") or self._hold("backoff") or self._hold("locked") or self._hold("too_many"):
            return
        if self._password_refusal(self.wall()) is not None:
            return
        self.retry_auto = False
        reason = self.retry_reason or self.acct.get("mfa_reason") or "first"
        allow, self.retry_reason, self.retry_allow = self.retry_allow, None, None
        await self._auto_signin(reason=reason, allow_from=allow)

    async def _retry_signin_save(self):
        token, cred_rev, gen = self.signin_unsaved
        if gen != self.cred_gen or cred_rev != (self.acct.get("cred_rev") or ""):
            self.signin_unsaved = None
            return
        res = await self._signed_in(token, cred_rev, by_tap=False)
        if res != "failed":
            self.signin_unsaved = None
        if res == "cred_changed":
            self._spawn(self.poll())

    async def _saved(self, email, password, cred_rev):
        mac = self._mac(email, password) if email and password else ""
        if mac != self.cred_mac:
            await self._drop_everything()
            self.email, self.password, self.cred_mac = email, password, mac
            self._reset_for_new_creds(cred_rev)
            if not mac:
                self._enter("starting")
                return
            await self._resume_or_gate(reason="first")
            return
        # The same values saved again: only mfa_unsupported reacts, with one gated sign-in (UX change 6).
        self._set(cred_rev=cred_rev)
        self._drop_challenges()
        if self.state() == "mfa_unsupported" and not (self._hold("locked") or self._hold("too_many")):
            await self._auto_signin(reason="first", allow_from=("mfa_unsupported",))

    def _reset_for_new_creds(self, cred_rev):
        self.cred_gen += 1
        self.retry_auto = False
        self.inherited_marker = False
        self._marker_maybe_landed = False   # the marker below is for the old record (other email/password)
        self.retry_reason = self.retry_allow = self.retry_resume = self.signin_unsaved = None

        def mut(d):
            d["account"] = {"cred_mac": self.cred_mac, "cred_rev": cred_rev, "state": "starting",
                            "occurrence_id": _rand.token_hex(8), "rev": 0, "dead_rev": 0,
                            "epoch": _rand.token_hex(8)}
            self._new_episode(d)
            d["holds"].pop("too_many", None)
            d["holds"].pop("backoff", None)
            d["backoff_step"] = 0
            d["pending"] = None
        self.store.commit(mut)

    def _hold_access(self, tok):
        """Keep a sign-in grant's access token and expiry in memory for the worker's first client (review r4
        item 1), so a token that can't be saved yet still runs on the session GE gave. Never persisted."""
        tok = tok if isinstance(tok, dict) else {}
        at, rt, exp = tok.get("access_token"), tok.get("refresh_token"), tok.get("expires_in")
        if isinstance(at, str) and at and isinstance(rt, str) and rt and isinstance(exp, (int, float)) and exp > 0:
            # gehomesdk's own margin (expires_in - 120 s), so the client treats it exactly like one it fetched.
            self.session_access = (rt, at, datetime.datetime.now() + datetime.timedelta(seconds=exp - 120))
        else:
            self.session_access = None

    def access_for(self, token):
        """(access_token, expiry) from the grant that produced ``token``, or None."""
        held = self.session_access
        return (held[1], held[2]) if held is not None and held[0] == token else None

    async def _drop_everything(self):
        self.cred_gen += 1
        self.token = None
        self.session_access = None
        self.signin_unsaved = self.retry_resume = None
        self._clear_unsaved()
        self._drop_challenges()
        await self._drop_attempt()
        if self.finish_task is not None and not self.finish_task.done():
            self.finish_task.cancel()
        self.finish_task = None
        if self.on_signed_out is not None:
            await self.on_signed_out()

    def _drop_challenges(self):
        self.challenges.clear()
        self.step += 1

    async def _drop_attempt(self):
        att, self.attempt = self.attempt, None
        if att is not None:
            await att.close()

    async def _resume_or_gate(self, reason):
        """Use the stored token for these credentials if there is one; else the gate (automatic)."""
        if not self.expired_out and self.state() == "needs_mfa" and self.acct.get("last_error") == SAVE_LOST_ERROR:
            # save_lost from before a restart: the session it was holding is gone. The writer may still have
            # committed the token before recovery flipped the state (review r5 item 1), so the vault decides:
            # a token written after save_lost began resumes as ok (no push); anything else is signed out.
            await self._reconcile_lost()
            return
        if self.state() in NO_AUTO:
            return
        started = self.wall()
        try:
            rec = await self._vcall(self.vault.record, self.record_name)
        except _vault.Unsupported:
            self.unavailable = True
            log.warning("hub can't fence token writes; stopped")
            return
        except Exception as exc:
            # The hub was busy: no password sign-in on a failed read (the token may be there); the next
            # poll reads it again (review round 2, item 5).
            log.info("session record read failed: %s", type(exc).__name__)
            self.retry_resume = ("resume", reason)
            return
        if not self._record_current(rec):
            # The vault's credentials moved after these were applied (review r10 item 1): no token from it and no
            # sign-in; the next poll applies the new credentials first.
            log.info("session record from other credentials: waiting for the next poll")
            self.retry_resume = ("resume", reason)
            return
        token = self._token_from(rec)
        if not token and self._fenced(started):
            # A token write sent before this read may still land (review r13): no password sign-in yet.
            log.info("no saved token yet, but a write may still land: checking again after the write fence")
            self.retry_resume = ("resume", reason)
            return
        if token and self._newer_may_land(started, rec.rev):
            # An older token while a newer one's write may still land (review r14 item 1: a rotation whose
            # save was unresolved when the process died). GE has likely retired it, so it isn't used: no grant
            # and no password sign-in; the next poll reads again.
            log.info("saved token is older than a write that may still land: checking again after the write fence")
            self.retry_resume = ("resume", reason)
            return
        if self._unconfirmed_rev() and not self._fenced(started):
            # A read made after the fence of every write sent: what it shows is final. A write it doesn't show
            # never landed, so it no longer holds back a password sign-in (review r14 item 1).
            self._set(write_fence_rev=0)
        if token:
            self.token = token
            if self.state() != "ok":
                self._enter("ok", extra={"rev": rec.rev or 0})
            else:
                self._set(rev=rec.rev or 0)
            if self.on_token is not None:
                await self.on_token(token)
            return
        await self._auto_signin(reason=reason)

    async def _settle_unconfirmed(self):
        """Review r15: a token write whose outcome this account never saw (a writer that gave up, a reply lost)
        and whose fence has passed, read once in the poll. A newer token for these credentials is used (ok, no
        password sign-in); otherwise the write is settled as never landed and Send code may sign in. Returns True
        when the poll should stop here (a token was activated, or the vault couldn't tell)."""
        if self.tapping or (self.finish_task is not None and not self.finish_task.done()):
            return True
        started = self.wall()
        try:
            rec = await self._vcall(self.vault.record, self.record_name)
        except _vault.Unsupported:
            self.unavailable = True
            return True
        except Exception as exc:
            log.info("session record read failed: %s", type(exc).__name__)
            return True   # still busy; the next poll reads again
        if not self._record_current(rec) or self._fenced(started) or self.token is not None:
            return True   # another save, a new write sent meanwhile, or a token found by another path
        token = self._token_from(rec)
        rev = rec.rev or 0
        if token and rev > self._settled_rev():
            log.info("the token was saved after all: laundry alerts resume")
            self.token = token
            self._commit_ok(rev, by_tap=False)
            self._set(write_fence_rev=0)
            if self.on_token is not None:
                await self.on_token(token)
            return True
        log.info("no newer token was saved: a sign-in may go ahead")
        self._set(write_fence_rev=0)
        return False

    async def _reconcile_lost(self):
        started = self.wall()
        try:
            rec = await self._vcall(self.vault.record, self.record_name)
        except _vault.Unsupported:
            self.unavailable = True
            log.warning("hub can't fence token writes; stopped")
            return
        except Exception as exc:
            # Still save_lost (nothing to tap); the next poll reads it again.
            log.info("session record read failed: %s", type(exc).__name__)
            self.retry_resume = "resume"
            return
        if not self._record_current(rec):
            self.retry_resume = "resume"   # other credentials: the next poll applies them first
            return
        token = self._token_from(rec)
        lost_rev = self.acct.get("lost_rev")
        if token and isinstance(lost_rev, int) and (rec.rev or 0) > lost_rev \
                and not self._newer_may_land(started, rec.rev):
            log.info("the token was saved before the restart: laundry alerts resume")
            self.token = token
            self._enter("ok", extra={"rev": rec.rev, "lost_rev": None})   # one write (review r6 item 1)
            if self.on_token is not None:
                await self.on_token(token)
            return
        if self._fenced(started):
            # The writer's last write (from before the restart) may still land (review r13): still save_lost,
            # asked again after the write fence.
            log.info("save_lost: a write may still land: checking again after the write fence")
            self.retry_resume = "resume"
            return
        self._lost_gives_up()

    def _token_from(self, rec):
        if rec is None or not rec.value or not rec.rev or rec.rev <= (self.acct.get("dead_rev") or 0):
            return None
        try:
            doc = json.loads(rec.value)
        except ValueError:
            return None
        if not isinstance(doc, dict) or doc.get("cred_mac") != self.cred_mac:
            return None
        tok = doc.get("refresh_token")
        return tok if isinstance(tok, str) and tok else None

    # -- the client's reports ----------------------------------------------------------------------------
    async def revoked(self):
        """GE refused the refresh token (§1.8.3): one gated password sign-in, never a code."""
        async with self.lock:
            lost = self.save_lost()
            self.token = None
            self.session_access = None
            self._clear_unsaved()
            self._set(dead_rev=self.acct.get("rev") or 0)
            if self.on_signed_out is not None:
                await self.on_signed_out()
            if lost:
                # GE refused the token save_lost was holding: ordinary signed_out, which can Send.
                self._lost_gives_up()
                return
            if self.state() in NO_AUTO:
                return
            if self._hold("locked") or self._hold("too_many"):
                self._enter("needs_mfa", reason="signed_out")
                return
            await self._auto_signin(reason="signed_out")

    def refresh_gate(self, access_valid):
        """The client asks this before every refresh-token grant, proactive or on reconnect (§1.4, lead
        ruling b). While a rotated token is waiting for its vault write no further rotation may start, but
        alerts must not stop: ``reuse`` keeps the in-memory session (its access token is still good);
        ``blocked`` once that has expired too, which the card shows as an error, with no refresh until the
        write lands; ``go`` otherwise."""
        if self.unsaved is None:
            return "go"
        if access_valid:
            return "reuse"
        if not self.unsaved_expired:
            log.warning("rotated token still not saved and the access token expired: laundry alerts paused")
            self.unsaved_expired = True
            self._spawn(self._expired_out())
        return "blocked"

    async def _expired_out(self):
        """The in-memory session ran out while its token still isn't saved (review r4 item 2, ux.md v5.12):
        save_lost. Alerts stop, one "Laundry alerts paused" push, and the card offers nothing to tap; nothing
        is refreshed and no password sign-in starts while the background writer owns recovery. If the write
        lands the session resumes (no push); if the writer gives up, plain signed_out (:meth:`_lost_gives_up`)."""
        async with self.lock:
            if self.unsaved is None or not self.unsaved_expired or self.state() != "ok":
                return
            self.expired_out = True
            self.expired_since = self.mono()
            self._drop_challenges()
            occ = _rand.token_hex(8)
            if self.on_signed_out is not None:
                await self.on_signed_out()
            # lost_rev: the last saved rev, so a restart can tell a token the writer committed since (r5 item 1).
            intent = self._intent("save_lost", occ)
            self._set(state="needs_mfa", mfa_reason="signed_out", last_error=SAVE_LOST_ERROR, occurrence_id=occ,
                      lost_rev=self.acct.get("rev") or 0, push=intent)
            self._fire(intent)

    def save_lost(self):
        """In save_lost: non-actionable (no challenge, every tap stale)."""
        return self.expired_out or (self.state() == "needs_mfa" and self.acct.get("last_error") == SAVE_LOST_ERROR)

    def _lost_gives_up(self, keep_marker=False):
        """save_lost ends without the write (the writer gave up, or a restart lost the session): the ordinary
        signed-out card, which can Send, and the existing signed_out push (one more). ``keep_marker``: a write
        made under a tapped sign-in's pending marker may have landed and the vault couldn't say yet, so the
        marker stays for recovery (review r12)."""
        self.expired_out, self.expired_since = False, None
        self.token = None
        self.session_access = None
        self._drop_challenges()
        occ = _rand.token_hex(8)
        intent = self._intent("signed_out", occ)

        def mut(d):
            # The outcome, its push intent and a first sign-in's pending marker settle in one commit (review r5
            # item 2, r6 item 2): a restart finds no marker to reconcile and replays the intent if the outbox
            # hadn't taken it yet, so exactly one push.
            d["account"].update(state="needs_mfa", mfa_reason="signed_out", last_error="", occurrence_id=occ,
                                lost_rev=None, push=intent)
            if not keep_marker:
                d["pending"] = None
            elif d.get("pending") is not None:
                # The kept marker has had its signed_out push (review r13 item 2): recovery finding it absent
                # later only clears it, before or after a restart.
                d["pending"]["signed_out"] = occ
        if not keep_marker:
            self._marker_maybe_landed = False
        self.store.commit(mut)
        self._fire(intent)

    async def _resume_saved(self):
        """The token that was stuck is saved after all: back to ok on it (no grant, no password, no push)."""
        async with self.lock:
            if not self.expired_out or self.token is None or self.unsaved is not None:
                return
            self.expired_out, self.expired_since = False, None
            if self.state() == "needs_mfa" and self.acct.get("mfa_reason") == "signed_out":
                self._enter("ok", extra={"lost_rev": None})   # one write (review r6 item 1)
                if self.on_token is not None:
                    await self.on_token(self.token)
            else:
                self._set(lost_rev=None)

    def unsaved_error(self):
        """The signed-in card's note while a token is unsaved (ux.md v5.10, review r3 item 1): ``save_pending``
        (info) while the writes are failing, ``save_failed`` (a warning) after 10 min of them; no push for
        either. Once the session in memory runs out the account is signed out instead (:meth:`_expired_out`)."""
        if self.unsaved is None:
            return ""
        if self.unsaved_since is not None and self.mono() - self.unsaved_since >= UNSAVED_ERROR_S:
            return "save_failed"
        return "save_pending"

    def _clear_unsaved(self):
        self.unsaved = None
        self.unsaved_since = None
        self.unsaved_expired = False
        self.expired_out, self.expired_since = False, None
        self.saved.set()
        t, self.retry_task = self.retry_task, None
        if t is not None and not t.done() and t is not asyncio.current_task():
            t.cancel()

    async def rotated(self, refresh_token):
        """A rotated refresh token from the client: fenced write at rev + 1 (§1.4)."""
        async with self.lock:
            if self.token is None:
                return
            self.token = refresh_token
            res = await self._write_token(refresh_token, self.acct.get("cred_rev") or "")
            if res == "failed":
                log.info("rotated token not saved yet; retrying in the background")
                if self.unsaved is None:
                    self.unsaved_since = self.mono()
                self.unsaved = refresh_token
                self.saved.clear()
                if self.retry_task is None or self.retry_task.done():
                    self.retry_task = self._spawn(self._retry_rotation())
            else:
                self._clear_unsaved()
        if res == "cred_changed":
            await self.poll()

    async def _retry_rotation(self):
        """The one background writer for the unsaved rotated token. The refresh gate stays shut until it
        is written, or until it no longer matters (signed out, credentials changed)."""
        delay = ROTATE_RETRY_S
        res = None
        try:
            while True:
                await asyncio.sleep(delay)
                async with self.lock:
                    tok = self.unsaved
                    if tok is None or self.token != tok:
                        return
                    if self.expired_out and self.mono() - (self.expired_since or 0) >= SAVE_LOST_GIVE_UP_S:
                        # save_lost for too long: the writer gives up and the admin can sign in again. If a write
                        # under a tapped sign-in's marker may have landed, the vault is asked first (review r12).
                        marker = self.store.data.get("pending")
                        verdict = "absent"
                        if marker and self._marker_maybe_landed and marker.get("name") == self.record_name:
                            verdict, vtok, vrev = await self._marker_verdict(marker)
                        if verdict == "ok":
                            log.info("the tapped sign-in's token was saved after all: resuming")
                            self.token = vtok
                            self.unsaved = None
                            self.expired_out, self.expired_since = False, None
                            self._commit_ok(vrev)
                            res = "landed"
                            if self.on_token is not None:
                                await self.on_token(vtok)
                            return
                        log.warning("token still not saved; giving up: signed out")
                        res = "gave_up"
                        self._lost_gives_up(keep_marker=verdict == "unknown")
                        return
                    res = await self._write_token(tok, self.acct.get("cred_rev") or "")
                    if res == "ok" and self.store.data.get("pending"):
                        # A tapped sign-in's token that missed its save deadline: now saved, so a restart
                        # has nothing to reconcile.
                        self.store.commit(lambda d: d.__setitem__("pending", None))
                        self._marker_maybe_landed = False
                    if res != "failed":
                        return
                delay = min(delay * 2, 300)
        finally:
            if self.retry_task is asyncio.current_task():
                self.retry_task = None
            if self.unsaved is None or res != "failed":
                self.unsaved = None
                self.unsaved_since = None
                self.unsaved_expired = False
                self.saved.set()
            if res == "cred_changed":
                self._spawn(self.poll())
            elif res not in (None, "failed") and self.expired_out:
                self._spawn(self._resume_saved())

    async def _write_token(self, token, cred_rev, attempts=3):
        rev = (self.acct.get("rev") or 0) + 1
        value = json.dumps({"cred_mac": self.cred_mac, "refresh_token": token, "saved_at": int(self.wall())})
        self._last_write_unknown = False
        for _ in range(attempts):
            self._fence_write(rev)
            try:
                res = await self._vcall(self.vault.write, self.record_name, value, rev, cred_rev)
            except _vault.Unsupported:
                self.unavailable = True
                return "unsupported"
            except Exception as exc:
                log.info("token write failed: %s", type(exc).__name__)
                self._last_write_unknown = True   # the RPC may have landed with its reply lost
                if self.store.data.get("pending"):
                    self._marker_maybe_landed = True
                return "failed"
            if res.result in ("written", "same"):
                self._set(rev=rev)
                return "ok"
            if res.result == "cred_changed":
                return "cred_changed"
            rev = (res.rev or rev) + 1  # conflict: a newer rotation is stored under this name
        return "failed"

    # -- the gate (automatic password sign-ins) -----------------------------------------------------------
    def _password_refusal(self, now):
        """None if a password sign-in may run now, else (outcome, retry_at)."""
        busy = self._hold("busy")
        if busy:
            return "busy", busy
        if self._unconfirmed_rev():
            # A token write newer than any token known dead or saved may have landed (review r14 item 1, r15):
            # no password sign-in, automatic or tapped, until its fence has passed and a poll has read the vault
            # after it (the read runs in the poll, never in a tap: the tap holds the hub's install-row lock).
            if self._fenced(now):
                return "busy", self.acct.get("write_fence")
            return "busy", now + SETTLE_WAIT_S
        times = sorted(t for t in self.store.data["limits"]["passwords"] if now - t < DAY)
        if len(times) >= PASSWORDS_DAY:
            return "daily_limit", times[0] + DAY
        if times and now - times[-1] < PASSWORD_GAP_S:
            return "too_soon", times[-1] + PASSWORD_GAP_S
        return None

    def _debit(self, kind, extra=None):
        now = self.wall()

        def mut(d):
            self.store.prune(d, DAY, now, kind)
            d["limits"][kind].append(now)
            if extra is not None:
                extra(d)
        self.store.commit(mut)

    async def _auto_signin(self, reason, allow_from=None):
        if self.save_lost() or self._recovery_owed():
            return   # never a password sign-in while a saved token may be waiting (review r11 item 3)
        state = self.state()
        if state in NO_AUTO and (allow_from is None or state not in allow_from):
            return
        if allow_from is None and self._unconfirmed_rev():
            # GE refused a token (or none was found) while a newer token's write is unsettled (review r14 item 1):
            # the vault is read again, after that write's fence, before any password sign-in.
            log.info("a newer token write may have landed: reading the vault again before any sign-in")
            self.retry_resume = ("resume", reason)
            if self.state() == "ok":
                self._enter("starting")
            return
        if self.signin_unsaved is not None:
            # GE already gave a token that only failed to save: save it, never sign in again for it.
            await self._retry_signin_save()
            return
        if (self._hold("locked") or self._hold("too_many") or self._hold("backoff")
                or self._password_refusal(self.wall()) is not None):
            # Deferred by a hold or the password budget (review round 2, item 5): the poll comes back to it
            # once the hold has passed, with the same reason; no edit or restart needed.
            self.retry_auto = True
            self.retry_reason, self.retry_allow = reason, allow_from
            if self.state() == "ok":
                self._enter("starting")
            return
        self._debit("passwords")
        await self._drop_attempt()
        permits = guard.Permits(clock=self.mono)
        session, glog = self._session(permits)
        att = Attempt(session, glog, permits, self.cred_gen, self.mono())
        keep = False
        try:
            res = await asyncio.wait_for(password_login(session, permits, self.email, self.password),
                                         30)
            if getattr(res, "mfa_required", False):
                self._enter("needs_mfa", reason=reason)  # the guard stopped the walk before any chooser GET
                return
            token = (res.token or {}).get("refresh_token")
            if not token:
                self._failed_gate("refused")
                return
            self._hold_access(res.token)
            cred_rev = self.acct.get("cred_rev") or ""
            saved = await self._signed_in(token, cred_rev, by_tap=False)
            if saved == "failed":
                # The vault write failed (review round 2, item 5): keep the token in memory and write it again
                # at the next poll, with no second password POST.
                log.info("signed in, but the token isn't saved yet; retrying")
                self.signin_unsaved = (token, cred_rev, self.cred_gen)
            elif saved == "cred_changed":
                self._spawn(self.poll())
        except guard.Refused as exc:
            keep = self._refused_walk(exc, att, by_tap=False, reason=reason)
        except GeAuthFailedError as exc:
            self._auth_failed(exc, permits, by_tap=False)
        except (GeGeneralServerError, aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
            log.info("sign-in failed (transient): %s", type(exc).__name__)
            self._failed_gate(None)
        finally:
            if keep:
                self.attempt = att
            else:
                await att.close()

    def _failed_gate(self, state):
        step = min(self.store.data["backoff_step"], len(BACKOFF_S) - 1)
        until = self.wall() + BACKOFF_S[step]
        self.retry_auto = True

        def mut(d):
            d["holds"]["backoff"] = until
            d["backoff_step"] = step + 1
        self.store.commit(mut)
        if state is not None:
            self._enter(state, retry_at=until)
        elif self.state() == "ok":
            self._enter("starting")

    def _auth_failed(self, exc, permits, by_tap):
        if permits.last_status == 429:
            self._busy(permits.retry_after)
            if not by_tap:
                self.retry_auto = True
            return "busy"
        if str(exc).startswith("Authentication failed:"):
            self._enter("bad_credentials", by_tap=by_tap)
            return "bad_credentials"
        if by_tap:
            return "rejected"
        self._failed_gate("refused")
        return "refused"

    def _busy(self, retry_after):
        try:
            secs = int(retry_after)
        except (TypeError, ValueError):
            secs = BUSY_DEFAULT_S
        secs = max(1, min(secs, BUSY_MAX_S))
        return self._set_hold("busy", secs)

    def _refused_walk(self, exc, att, by_tap, reason):
        """GE's walk reached a page the guard won't go past. True when the attempt is kept (paused)."""
        if exc.reason == "mfa":
            self._enter("needs_mfa", reason=reason, by_tap=by_tap)
            return False
        if exc.reason == "mfa_enrolment":
            self._enter("mfa_unsupported", by_tap=by_tap)
            return False
        if exc.reason in ("needs_terms", "needs_consent"):
            page = att.permits.accept_page
            kind = "terms" if exc.reason == "needs_terms" else "consent"
            if page and page.get("kind") == kind and not page.get("invalid"):
                att.stage, att.purpose = "paused", kind
                self._enter(exc.reason, by_tap=by_tap)
                return True
            log.info("GE's %s page didn't validate", kind)
            self._enter("refused", by_tap=by_tap)
            return False
        if exc.reason == "callback":
            # GE's redirect carried a code or error that isn't our callback with our state (§1.7.2).
            log.warning("sign-in refused: the OAuth callback didn't match this attempt (%s; keys %s)",
                        exc.detail or "-", ",".join(exc.keys) or "-")
            if by_tap:
                self._enter("refused", by_tap=True)
            else:
                self._failed_gate("refused")
            return False
        log.info("sign-in walk refused: %s", exc.reason)
        self._enter("refused", by_tap=by_tap)
        return False

    async def _signed_in(self, token, cred_rev, by_tap):
        """A fresh refresh token outside any tap (or after the hook returned): save it, fenced, then run."""
        self.token = token
        res = await self._write_token(token, cred_rev)
        if res == "ok":
            self._commit_ok(self.acct.get("rev") or 0, by_tap=by_tap)
            if self.on_token is not None:
                await self.on_token(token)
            return "ok"
        self.token = None
        return res

    # -- the account hook --------------------------------------------------------------------------------
    def _live_attempt(self):
        att = self.attempt
        if att is None or att.cred_gen != self.cred_gen:
            return None
        if att.stage == "code" and self.mono() - (att.code_at or att.created) > ATTEMPT_S:
            return None
        if att.stage == "paused" and self.mono() - att.created > ATTEMPT_S:
            return None
        return att

    CHALLENGES_MAX = 16

    def _challenge(self, cred_rev, purpose, stage):
        """A fresh challenge for every actionable read (§1.7.2). Earlier ones for the same step stay valid,
        so another tab reading the card doesn't void this one; the first tap bumps the step and so spends
        every challenge of that step: one tap per GE step, however many IDs were handed out."""
        now = self.mono()
        live = {k: c for k, c in self.challenges.items() if c["step"] == self.step and c["expires"] > now}
        while len(live) >= self.CHALLENGES_MAX:
            del live[min(live, key=lambda k: live[k]["expires"])]
        cid = _rand.token_hex(16)
        att = self.attempt
        live[cid] = {"step": self.step, "purpose": purpose, "stage": stage, "cred_rev": cred_rev,
                     "cred_gen": self.cred_gen, "attempt": att.id if att else None, "expires": now + CHALLENGE_S}
        self.challenges = live
        return cid

    def account_state(self, cred_rev):
        acct, now = self.acct, self.wall()
        email = mask_email(self.email)
        if self.unavailable:
            return ap.AccountState("starting", email=email)
        if cred_rev != acct.get("cred_rev"):
            # A save the 60 s poll hasn't seen yet: no challenge until it has.
            self._spawn(self.poll())
            return ap.AccountState("starting", email=email)
        if self.tapping or not self.started or self._recovery_owed():
            # A tap is waiting on GE (review round 2, item 3): the step has moved but the card's state hasn't
            # yet, so no challenge is issued; the card reads "Checking the sign-in…" until the tap ends. The
            # same before this process has read the credentials, and while a pending save is unreconciled
            # (review r11 item 2): nothing on the card can be tapped until they are checked.
            return ap.AccountState("starting", email=email)
        if self.state() == "mfa_locked" and not self._hold("locked"):
            # The hold is over: back to Send code, and nothing signs in by itself (UX change 4).
            self._enter("needs_mfa", reason=acct.get("mfa_reason") or "first", by_tap=True)
        state = self.state()
        last_error = acct.get("last_error") or ""
        kw = {"email": email, "last_error": last_error}
        if self.save_lost():
            # Review r4 item 2: the background writer owns recovery; nothing to tap, so no challenge.
            return ap.AccountState("needs_mfa", email=email, mfa_reason="signed_out", last_error=SAVE_LOST_ERROR)
        if state != "ok" and last_error == SAVE_LOST_ERROR:
            # save_failed off the signed-in card means save_lost only (lead ruling, no SDK state for it): a
            # card that can be tapped never carries it, whatever the store says.
            last_error = kw["last_error"] = ""
        if acct.get("retry_at"):
            kw["retry_at"] = acct["retry_at"]
        if state == "ok":
            # A rotated token that won't save (lead ruling b): an error on the card after 10 min, and another
            # once the in-memory session has run out too.
            kw["last_error"] = self.unsaved_error() or (last_error if last_error not in ("save_pending",
                                                                                      "save_failed") else "")
            machines = tuple(self.machines())[:ap.MAX_ACCOUNT_MACHINES]
            if machines:
                kw.update(machines=machines, machines_cred_rev=cred_rev)
            return ap.AccountState("ok", **kw)
        if state == "finishing":
            if self.store.data.get("pending"):
                kw["save_until"] = self.store.data["pending"].get("save_until")
            return ap.AccountState("finishing", **kw)
        if state in ("needs_terms", "needs_consent"):
            att = self._live_attempt()
            if att is not None and att.stage == "paused":
                kw.update(challenge=self._challenge(cred_rev, att.purpose, "accept"), purpose=att.purpose,
                          terms_url=(att.permits.accept_page or {}).get("terms_url", ""))
            return ap.AccountState(state, **kw)
        if state == "needs_mfa":
            ep = self._episode()
            att = self._live_attempt()
            stage = "code" if att is not None and att.stage == "code" else "send"
            hold = max(self._hold("too_many") or 0, self._hold("locked") or 0)
            if stage == "send":
                hold = max(hold, self._fence_hold(now))
            kw.update(mfa_stage=stage, mfa_reason=acct.get("mfa_reason") or "first",
                      challenge=self._challenge(cred_rev, "mfa", stage), purpose="mfa")
            if hold:
                kw["hold_until"] = hold
            resend = ep.get("resend_at", 0)
            if stage == "send" and last_error == "no_answer":
                # "No code to enter yet": the next send needs a password sign-in, so its countdown is the
                # later of the B cooldown and the password gap; it never shows a tap that is too soon.
                pw = self._password_refusal(now)
                if pw is not None and pw[0] == "too_soon":
                    resend = max(resend, pw[1])
            if resend > now:
                kw["resend_at"] = resend
            if last_error == "wrong_code":
                kw["tries_left"] = max(0, EPISODE_CODES - ep.get("codes", 0))
            return ap.AccountState("needs_mfa", **kw)
        if state == "mfa_locked":
            hold = self._hold("locked")
            if hold:
                kw["hold_until"] = hold
            return ap.AccountState("mfa_locked", **kw)
        if state in ("mfa_unsupported", "bad_credentials"):
            fence = self._fence_hold(now)
            if fence:
                kw["hold_until"] = fence
        return ap.AccountState(state, **kw)

    def _fence_hold(self, now):
        """When Send code (a password sign-in) is refused as busy because a newer token write may have landed
        (review r14 item 1, lead ruling; r15): its end, shown on the card so the button waits instead of failing."""
        refused = self._password_refusal(now) if self._unconfirmed_rev() else None
        return refused[1] if refused is not None and refused[0] == "busy" else 0

    # -- the account_accept hook -------------------------------------------------------------------------
    async def accept(self, challenge, cred_rev, mono_deadline, action, code=None, tap=None):
        if self.unavailable:
            return ap.AccountResult("stale")
        if self.mono() >= mono_deadline:
            return ap.AccountResult("stale")
        if action == "mfa_verify":
            try:
                code = ap.normalize_code(code)
            except ValueError:
                return ap.AccountResult("bad_format")
        got = await self._tap_lock(mono_deadline)
        if got != "ok":
            return ap.AccountResult(got)
        try:
            return await self._accept_locked(challenge, cred_rev, mono_deadline, action, code, tap)
        finally:
            self.lock.release()

    async def _accept_locked(self, challenge, cred_rev, mono_deadline, action, code, tap):
        # Checked again after the lock: a wait here must not outlive the hub's deadline.
        if self.mono() >= mono_deadline - 1:
            return ap.AccountResult("stale")
        if self.save_lost() or not self.started or self._recovery_owed():
            # Review r4 item 2: no tap acts while the writer owns recovery, whatever challenge it carries; nor
            # before the credentials are read, nor while a pending save is unreconciled (review r11 items 2-4).
            return ap.AccountResult("stale")
        c = self.challenges.get(challenge)
        want = {"accept": ("terms", "consent"), "mfa_send": ("mfa",), "mfa_verify": ("mfa",)}[action]
        if (c is None or c["step"] != self.step or c["expires"] <= self.mono() or c["cred_gen"] != self.cred_gen
                or c["cred_rev"] != cred_rev or cred_rev != self.acct.get("cred_rev")
                or c["purpose"] not in want or (action == "mfa_verify" and c["stage"] != "code")):
            if c is not None and c["expires"] <= self.mono() and action == "accept":
                self._fresh_form_after_expiry()
            return ap.AccountResult("stale")
        # The card the challenge was drawn for must still be the one on screen (review round 2, item 3):
        # the same attempt and, for Send code / Sign in, the same stage. Checked before anything is spent.
        if c["attempt"] != (self.attempt.id if self.attempt else None) or (
                action != "accept" and c["stage"] != self._mfa_stage()):
            return ap.AccountResult("stale")
        # Consume: every challenge of this step is spent by this one tap.
        self._drop_challenges()
        self.tapping, self.tap = True, tap
        try:
            if action == "accept":
                return await self._accept(c, mono_deadline)
            if action == "mfa_send":
                return await self._send(mono_deadline)
            return await self._verify(code, mono_deadline)
        except TapAbandoned:
            # The hook gave up before this request left: nothing was sent (the hub says so).
            return ap.AccountResult("error")
        except asyncio.CancelledError:
            if tap is not None and tap.dispatched:
                await self._lost_tap(action)
            raise
        finally:
            self.tapping, self.tap = False, None

    def _dispatch(self):
        """Called right before each GE request of a tap: marks the tap dispatched, or refuses if the hook
        already answered (lead ruling Q3 i)."""
        if self.tap is not None and not self.tap.dispatch():
            raise TapAbandoned()

    async def _lost_tap(self, action):
        """The hook timed out after this tap's request may have left (lead ruling Q3 i): no_answer, the
        debits stay spent, and nothing is retried. A Send code leaves no code form ("No code to enter yet",
        v16.4 step 7); a Sign in keeps the code row with its no_answer note."""
        reason = self.acct.get("mfa_reason") or "first"
        if action == "mfa_send":
            if self.attempt is not None and self.attempt.stage != "paused":
                await self._drop_attempt()
            if self.state() in ("needs_mfa", "bad_credentials", "mfa_unsupported", "mfa_locked"):
                self._enter("needs_mfa", reason=reason, by_tap=True, last_error="no_answer")
        elif action == "mfa_verify":
            if self.state() == "needs_mfa":
                self._set(last_error="no_answer")

    def _mfa_stage(self):
        att = self._live_attempt()
        return "code" if att is not None and att.stage == "code" else "send"

    def _fresh_form_after_expiry(self):
        now = self.mono()
        if self.last_expiry_signin is None or now - self.last_expiry_signin >= CHALLENGE_S:
            self.last_expiry_signin = now
            self._spawn(self._expired_retry())

    async def _expired_retry(self):
        async with self.lock:
            await self._auto_signin(reason=self.acct.get("mfa_reason") or "first",
                                    allow_from=("needs_terms", "needs_consent"))

    def _hold_refusal(self):
        locked = self._hold("locked")
        if locked:
            return ap.AccountResult("locked")
        too_many = self._hold("too_many")
        if too_many:
            return ap.AccountResult("too_many", retry_at=too_many)
        busy = self._hold("busy")
        if busy:
            return ap.AccountResult("busy", retry_at=busy)
        return None

    def _remaining(self, mono_deadline):
        return mono_deadline - self.mono() - 1

    # Send code (§1.8.1 steps 1–8).
    async def _send(self, mono_deadline):
        if self.save_lost():
            return ap.AccountResult("stale")   # never a password or two-step request during save_lost
        now = self.wall()
        att = self._live_attempt()
        if att is not None and att.stage != "code":
            att = None
        if att is None and self.attempt is not None:
            await self._drop_attempt()  # v16.3: an expired attempt is dropped before the limits are read
        refusal = self._hold_refusal()
        if refusal:
            return refusal
        ep = self._episode()
        if ep.get("resend_at", 0) > now:
            # The cooldown after a B holds with or without a live attempt (a lost B dropped it, §1.8.1 step 7).
            return ap.AccountResult("too_soon", retry_at=ep["resend_at"])
        if ep.get("sends", 0) >= EPISODE_SENDS:
            until = self._set_hold("too_many", HOLD_TOO_MANY_S)
            self._set(last_error="too_many")
            return ap.AccountResult("too_many", retry_at=until)
        day = sorted(t for t in self.store.data["limits"]["sends"] if now - t < DAY)
        if len(day) >= DAY_SENDS:
            return ap.AccountResult("too_many", retry_at=day[0] + DAY)
        if att is None:
            refused = self._password_refusal(now)
            if refused is not None:
                outcome, at = refused
                return ap.AccountResult(outcome, retry_at=at)
            att, early = await self._tap_signin(mono_deadline)
            if early is not None:
                return early
        return await self._a_then_b(att, mono_deadline)

    async def _tap_signin(self, mono_deadline):
        """The password sign-in of a Send code tap, with the chooser permit armed. (attempt, None) when the
        chooser validated, else (None, result)."""
        self._debit("passwords")
        permits = guard.Permits(clock=self.mono)
        permits.arm_chooser()
        session, glog = self._session(permits)
        att = Attempt(session, glog, permits, self.cred_gen, self.mono())
        keep = False
        try:
            remaining = self._remaining(mono_deadline)
            if remaining <= 0:
                return None, ap.AccountResult("send_failed")
            self._dispatch()
            res = await asyncio.wait_for(password_login(session, permits, self.email, self.password),
                                         remaining)
            if not getattr(res, "mfa_required", False):
                token = (res.token or {}).get("refresh_token")
                if not token:
                    return None, ap.AccountResult("rejected")
                self._hold_access(res.token)
                self._finish_later(token=token)
                return None, ap.AccountResult("finishing")
            if permits.chooser != "used" or not permits.chooser_valid:
                self._enter("mfa_unsupported", by_tap=True)
                return None, ap.AccountResult("send_failed", next_state="mfa_unsupported")
            keep = True
            return att, None
        except guard.Refused as exc:
            keep = self._refused_walk(exc, att, by_tap=True, reason=self.acct.get("mfa_reason") or "first")
            nxt = self.state()
            return None, ap.AccountResult("rejected", next_state=nxt if nxt != "needs_mfa" else "")
        except GeAuthFailedError as exc:
            what = self._auth_failed(exc, permits, by_tap=True)
            if what == "busy":
                return None, ap.AccountResult("busy", retry_at=self._hold("busy") or self.wall() + BUSY_DEFAULT_S)
            if what == "bad_credentials":
                return None, ap.AccountResult("rejected", next_state="bad_credentials")
            return None, ap.AccountResult("rejected")
        except (asyncio.TimeoutError, aiohttp.ClientError, GeGeneralServerError, OSError) as exc:
            log.info("tapped sign-in failed: %s", type(exc).__name__)
            return None, ap.AccountResult("no_answer")
        finally:
            if keep:
                await self._drop_attempt()
                self.attempt = att
            else:
                await att.close()

    async def _a_then_b(self, att, mono_deadline):
        p = att.permits
        if self._remaining(mono_deadline) <= 0:
            return ap.AccountResult("send_failed")
        try:
            p.mint_send(mono_deadline - 1)
        except PermissionError:
            return ap.AccountResult("send_failed")
        self._dispatch()
        try:
            async with att.session.post(ACC + guard.SEND_A_PATH,
                                        data={"mfaType": p.method, "_csrf": p.mfa["body"]["_csrf"]},
                                        allow_redirects=False,
                                        timeout=aiohttp.ClientTimeout(total=self._remaining(mono_deadline))):
                pass
        except (guard.Refused, aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
            p.lock("A " + type(exc).__name__)
            return await self._send_failed(att)
        if p.last_status == 429:
            return ap.AccountResult("busy", retry_at=self._busy(p.retry_after))
        if p.locked or not p.interstitial or p.interstitial.get("invalid"):
            return await self._send_failed(att)
        if self._remaining(mono_deadline) <= 0:
            return await self._send_failed(att)  # step 8: nothing debited, B never sent
        now = self.wall()

        def debit(d):
            ep = d["account"].get("episode") or {"sends": 0, "codes": 0, "resend_at": 0}
            ep["sends"] = ep.get("sends", 0) + 1
            ep["resend_at"] = now + RESEND_S
            d["account"]["episode"] = ep
        try:
            self._debit("sends", debit)
        except OSError:
            return await self._send_failed(att)
        try:
            p.mint_process(mono_deadline - 1)
        except PermissionError:
            return await self._send_failed(att)
        self._dispatch()
        att.stage, att.code_at = "code", self.mono()
        try:
            async with att.session.post(ACC + guard.SEND_B_PATH + "?emailType=MFA_VERIFICATION",
                                        data={"mfaType": p.method, "_csrf": p.interstitial["csrf"]},
                                        allow_redirects=False,
                                        timeout=aiohttp.ClientTimeout(total=max(0.1, self._remaining(mono_deadline)))):
                pass
        except guard.Refused:
            return await self._send_failed(att)
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            # Step 7 (v16.4): B left but its reply, the only source of the code form, never came. The debit
            # and the cooldown stand; no code form is kept, so the card shows "No code to enter yet" and a
            # Sign in is stale. A later Send code starts a new attempt; this B is never replayed.
            await self._drop_attempt()
            self._enter("needs_mfa", reason=self.acct.get("mfa_reason") or "first", by_tap=True,
                        last_error="no_answer")
            return ap.AccountResult("no_answer")
        if p.last_status == 429:
            return ap.AccountResult("busy", retry_at=self._busy(p.retry_after))
        if p.locked or not p.code_form or p.code_form.get("invalid"):
            await self._drop_attempt()
            self._enter("mfa_unsupported", by_tap=True)
            return ap.AccountResult("send_failed", next_state="mfa_unsupported")
        self._enter("needs_mfa", reason=self.acct.get("mfa_reason") or "first", by_tap=True)
        return ap.AccountResult("sent")

    async def _send_failed(self, att):
        # The attempt's permits are locked after an unexpected reply, so it can't be used again.
        if self.attempt is att:
            await self._drop_attempt()
        self._set(last_error="send_failed")
        return ap.AccountResult("send_failed")

    # Sign in with the code (§1.8.1 step 3).
    async def _verify(self, code, mono_deadline):
        att = self.attempt
        if att is None or att.cred_gen != self.cred_gen or att.stage != "code":
            return ap.AccountResult("stale")
        if self.mono() - (att.code_at or att.created) > ATTEMPT_S:
            await self._drop_attempt()
            self._set(last_error="expired")
            return ap.AccountResult("expired")
        refusal = self._hold_refusal()
        if refusal:
            return refusal
        p = att.permits
        if not p.code_form or p.code_form.get("invalid"):
            # B's reply never arrived: there is no code form to post to (nothing sent, no try counted).
            return ap.AccountResult("stale")
        ep, now = self._episode(), self.wall()
        if ep.get("codes", 0) >= EPISODE_CODES:
            until = self._set_hold("too_many", HOLD_TOO_MANY_S)
            await self._drop_attempt()
            return ap.AccountResult("too_many", retry_at=until)
        day = sorted(t for t in self.store.data["limits"]["codes"] if now - t < DAY)
        if len(day) >= DAY_CODES:
            return ap.AccountResult("too_many", retry_at=day[0] + DAY)
        if self._remaining(mono_deadline) <= 0:
            return ap.AccountResult("stale")

        def debit(d):
            e = d["account"].get("episode") or {"sends": 0, "codes": 0, "resend_at": 0}
            e["codes"] = e.get("codes", 0) + 1
            d["account"]["episode"] = e
        try:
            self._debit("codes", debit)
        except OSError:
            return ap.AccountResult("error")
        try:
            p.mint_verify(code, mono_deadline - 1)
        except PermissionError:
            return ap.AccountResult("stale")
        location = None
        self._dispatch()
        try:
            async with att.session.post(ACC + guard.VERIFY_PATH,
                                        data={"mfaType": p.method, "totpCode": code, "_csrf": p.code_form["csrf"]},
                                        allow_redirects=False,
                                        timeout=aiohttp.ClientTimeout(total=max(0.1, self._remaining(mono_deadline)))
                                        ) as resp:
                status = resp.status
                if p.after_c == "redirect":
                    location = resp.headers.get("Location", "")
        except guard.Refused as exc:
            if exc.reason == "callback":
                log.warning("verify rejected: callback_refused (%s; keys %s)", exc.detail or "-",
                            ",".join(exc.keys) or "-")
                await self._drop_attempt()  # the try stays debited; this attempt can't be finished
                self._set(last_error="")
                return ap.AccountResult("rejected")
            log.info("verify stale: guard refused (%s)", exc.reason)
            return ap.AccountResult("stale")
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            self._set(last_error="no_answer")
            return ap.AccountResult("no_answer")
        code = None
        reason = self.acct.get("mfa_reason") or "first"
        if status == 429:
            return ap.AccountResult("busy", retry_at=self._busy(p.retry_after))
        if p.locked == "ge_locked":
            self._set_hold("locked", HOLD_LOCKED_S)
            await self._drop_attempt()
            self._enter("mfa_locked", by_tap=True)
            return ap.AccountResult("locked")
        if location is not None:
            if self._finish_from(location, att, oauth_paths=None, tag="C", step="verify"):
                return ap.AccountResult("finishing")   # a callback or a hop: the exchange runs after the hook
            await self._drop_attempt()
            self._set(last_error="")
            return ap.AccountResult("rejected")
        if p.after_c == "rerender" and p.code_form and not p.code_form.get("invalid"):
            if self._episode().get("codes", 0) >= EPISODE_CODES:
                until = self._set_hold("too_many", HOLD_TOO_MANY_S)
                await self._drop_attempt()
                self._enter("needs_mfa", reason=reason, by_tap=True, last_error="too_many")
                return ap.AccountResult("too_many", retry_at=until)
            err = "expired" if p.code_form.get("expired") else "wrong_code"
            self._enter("needs_mfa", reason=reason, by_tap=True, last_error=err)
            return ap.AccountResult(err)
        log.warning("verify rejected: unexpected_reply (status %s, after %s, lock %s)", status,
                    p.after_c or "-", _lock_reason(p.locked))
        await self._drop_attempt()
        return ap.AccountResult("rejected")

    # Accept terms or consent (§1.7.2).
    async def _accept(self, c, mono_deadline):
        att = self._live_attempt()
        if att is None or att.stage != "paused" or att.id != c["attempt"] or att.purpose != c["purpose"]:
            return ap.AccountResult("stale")
        p = att.permits
        if self._remaining(mono_deadline) <= 0:
            return ap.AccountResult("stale")
        try:
            p.mint_accept(att.purpose, mono_deadline - 1)
        except PermissionError:
            return ap.AccountResult("stale")
        path = guard.TERMS_PATH if att.purpose == "terms" else guard.CONSENT_PATH
        body = dict(p.mfa["body"])
        p.accept_page = None
        self._dispatch()
        try:
            async with att.session.post(ACC + path, data=body, allow_redirects=False,
                                        timeout=aiohttp.ClientTimeout(total=max(0.1, self._remaining(mono_deadline)))
                                        ) as resp:
                status, location = resp.status, resp.headers.get("Location")
        except guard.Refused as exc:
            if exc.reason == "callback":
                log.warning("accept rejected: callback_refused (%s; keys %s)", exc.detail or "-",
                            ",".join(exc.keys) or "-")
                await self._drop_attempt()
                return ap.AccountResult("rejected")
            log.info("accept stale: guard refused (%s)", exc.reason)
            return ap.AccountResult("stale")
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return ap.AccountResult("no_answer")
        if status in (301, 302, 303, 307, 308) and location:
            # The consent/terms step hands back to our callback (validated: accepted), or to /oauth2/auth on
            # GE's accounts host, a hop whose walk hasn't validated a callback or a form yet (review round 2,
            # item 4): pending ("finishing") until the walk ends on our callback or on a form tapped separately.
            how = self._finish_from(location, att, oauth_paths=("/oauth2/auth",), tag="accept", step="accept")
            if how == "callback":
                return ap.AccountResult("accepted")
            if how == "hop":
                return ap.AccountResult("finishing")
        else:
            log.warning("accept rejected: unexpected_reply (status %s)", status)
        await self._drop_attempt()
        return ap.AccountResult("rejected")

    def _finish_from(self, location, att, oauth_paths, tag, step):
        """C's or the accept POST's redirect: our callback with our state (or, on the direct reply the guard
        bound to this very request, none: b3 ruling 1) → exchange its code; a hop on GE's accounts host →
        walk it later; anything else → False (the caller rejects). ``"callback"`` or ``"hop"`` when a finish
        was started."""
        v = guard.classify(location, att.permits.oauth_state, stateless_ok=att.permits.claim_direct(tag, location))
        if v.verdict == "ok":
            self._finish_later(auth_code=v.code, session_att=att)
            return "callback"
        if v.verdict != "none":
            log.warning("%s rejected: callback_not_accepted (%s; keys %s)", step, v.reason, ",".join(v.keys) or "-")
            return False
        try:
            target = URL(ACC + "/").join(URL(location))
        except (ValueError, TypeError):
            log.warning("%s rejected: redirect_not_accepted (unparsable)", step)
            return False
        if guard.authority(target) != guard.ACCOUNTS:
            log.warning("%s rejected: redirect_not_accepted (off the accounts host)", step)
            return False
        if oauth_paths is None and not target.path.startswith("/oauth2/"):
            log.warning("%s rejected: redirect_not_accepted (path outside /oauth2/)", step)
            return False
        if oauth_paths is not None and target.path not in oauth_paths:
            log.warning("%s rejected: redirect_not_accepted (path not allowed here)", step)
            return False
        self._finish_later(location=str(target), session_att=att)
        return "hop"

    # -- finishing after the hook returned (R9-2) ---------------------------------------------------------
    def _finish_later(self, *, token=None, auth_code=None, location=None, session_att=None):
        cred_rev = self.acct.get("cred_rev") or ""
        if session_att is not None:
            self.attempt = None  # the follow-up owns the jar now
        self._set(state="finishing", last_error="")
        self.finish_id = fid = _rand.token_hex(8)
        self.finish_task = self._spawn(self._finish(token, auth_code, location, session_att, cred_rev,
                                                    self.cred_gen, self.mono(), fid))

    def _finish_current(self, cred_rev, cred_gen, fid):
        """The finish still belongs to the account, credentials and tap that started it (checked before the
        exchange)."""
        return self._finish_owned(cred_gen, fid) and cred_rev == (self.acct.get("cred_rev") or "")

    def _finish_owned(self, cred_gen, fid):
        """The finish still belongs to the account and tap that started it, whatever save it is fenced to:
        once GE has handed over the token, a save of the same values is handled by one fenced write against
        the new save (review r10 item 3); new values bump cred_gen."""
        return (cred_gen == self.cred_gen and self.state() == "finishing"
                and fid is not None and fid == self.finish_id)

    def _abandon_finish(self, cred_gen, fid):
        """A finish whose credentials were saved again (same account) mid-way: nothing is exchanged or
        written for it, and the card goes back to Send code instead of staying on finishing."""
        self.token = None if self.state() == "finishing" else self.token
        if cred_gen == self.cred_gen and fid == self.finish_id and self.state() == "finishing":
            self.finish_id = None
            self._enter("needs_mfa", reason=self.acct.get("mfa_reason") or "first", by_tap=True,
                        last_error="finish_failed")

    async def _finish(self, token, auth_code, location, att, cred_rev, cred_gen, started, fid=None):
        await asyncio.sleep(0)  # let the hook's answer go first
        async with self.lock:
            try:
                if not self._finish_current(cred_rev, cred_gen, fid):
                    return self._abandon_finish(cred_gen, fid)
                if token is None:
                    token, paused = await self._exchange(att, auth_code, location, started)
                    if paused:
                        return
                if not self._finish_owned(cred_gen, fid):
                    return self._abandon_finish(cred_gen, fid)
                if not token:
                    self._enter("needs_mfa", reason=self.acct.get("mfa_reason") or "first", by_tap=True,
                                last_error="finish_failed")
                    return
                await self._save_finished(token, cred_rev, cred_gen, fid)
            finally:
                if att is not None and self.attempt is not att:
                    await att.close()

    async def _exchange(self, att, auth_code, location, started):
        """The token exchange: (refresh_token|None, paused). A walk can end on terms or consent instead."""
        for _ in range(2):
            try:
                if auth_code is None:
                    async with att.session.get(location, allow_redirects=False,
                                               timeout=aiohttp.ClientTimeout(total=EXCHANGE_TIMEOUT_S)) as resp:
                        auth_code = await _handle_response(att.session, resp)
                    if not att.permits.bound_code(auth_code):
                        att.permits.lock("callback")
                        raise guard.Refused("callback", "GET", guard.ACCOUNTS[1], "/oauth2/auth", detail="unbound")
                tok = await asyncio.wait_for(async_exchange_authorization_code(att.session, auth_code),
                                             EXCHANGE_TIMEOUT_S)
                self._hold_access(tok)
                return tok.get("refresh_token"), False
            except guard.Refused as exc:
                if exc.reason in ("needs_terms", "needs_consent"):
                    kept = self._refused_walk(exc, att, by_tap=True, reason="")
                    if kept:
                        self.attempt = att
                    return None, True
                if exc.reason == "callback":
                    log.warning("finish rejected: callback_refused on a followed hop (%s; keys %s)",
                                exc.detail or "-", ",".join(exc.keys) or "-")
                return None, False
            except GeAuthFailedError:
                return None, False
            except (aiohttp.ClientError, asyncio.TimeoutError, GeGeneralServerError, OSError):
                if self.mono() - started > FINISH_POLL_S:
                    return None, False
                await asyncio.sleep(1)
        return None, False

    async def _save_finished(self, token, cred_rev, cred_gen, fid=None):
        """Pending marker first, then the fenced write; retried with the same rev until save_until."""
        rev = (self.acct.get("rev") or 0) + 1
        key = self._fp_key()
        until = self.wall() + SAVE_S
        fp = fingerprint(key, token)
        self.store.commit(lambda d: d.__setitem__("pending", {
            "name": self.record_name, "rev": rev, "cred_rev": cred_rev, "fp": fp,
            "occurrence_id": None, "save_until": until}))
        self._marker_maybe_landed = False    # a new marker: none of its writes has been tried yet
        self.token = token
        delay = 2
        first_fail = None
        while True:
            if fid is not None and not self._finish_owned(cred_gen, fid):
                clear = self._marker_clear(fp)
                if clear is not None:
                    self.store.commit(clear)
                return self._abandon_finish(cred_gen, fid)
            if cred_gen != self.cred_gen:
                return
            if cred_rev != (self.acct.get("cred_rev") or ""):
                # A poll applied a same-value save during the exchange or the backoff: the write would be
                # refused, so go straight to the one write against the new save.
                res = "cred_changed"
            else:
                res = await self._write_token(token, cred_rev)
            if res == "ok":
                return await self._finish_saved(token)
            if res == "cred_changed":
                # A Settings save landed while this finish ran (#592 E4). The same values saved again: one
                # more fenced write against the new save. Different values, or that write failing too: the
                # token is dropped and the card leaves finishing for Send code (never stays on finishing).
                new_rev = await self._same_values_rev(cred_gen)
                if new_rev is not None:
                    def rebind(d):
                        d["account"]["cred_rev"] = new_rev
                        if d.get("pending") is not None:
                            d["pending"]["cred_rev"] = new_rev
                    self.store.commit(rebind)   # one write: a restart reconciles the marker against the new save
                    self._drop_challenges()
                    res = await self._write_token(token, new_rev, attempts=1)
                    if res == "ok":
                        return await self._finish_saved(token)
                # A refusal (cred_changed, conflict) or an unreadable re-read settles only this last write. If
                # ANY write of this finish failed in transit it may have landed (its reply lost): the marker
                # stays and the vault decides at the next poll (recovery; review r11, r12).
                self.token = None
                clear = self._marker_clear(fp)
                if cred_gen == self.cred_gen and self.state() == "finishing":
                    self.finish_id = None
                    self._enter("needs_mfa", reason=self.acct.get("mfa_reason") or "first", by_tap=True,
                                last_error="finish_failed", also=clear)
                elif clear is not None:
                    self.store.commit(clear)
                self._spawn(self.poll())
                return
            if first_fail is None:
                first_fail = self.mono()
            if self.wall() >= until:
                # GE gave a working session that the hub can't save yet (review r3 item 2): signed in on it,
                # no push; the background writer keeps the pending marker's rev, and only the session
                # running out (or a restart losing it) signs out.
                def done(d):
                    d["backoff_step"] = 0
                    d["holds"].pop("backoff", None)
                    self._new_episode(d)
                self.store.commit(done)
                self.unsaved, self.unsaved_since, self.unsaved_expired = token, first_fail, False
                self.saved.clear()
                self._enter("ok", by_tap=True)
                if self.on_token is not None:
                    await self.on_token(token)
                if self.retry_task is None or self.retry_task.done():
                    self.retry_task = self._spawn(self._retry_rotation())
                return
            self._set(state="finishing", last_error="save_pending")
            self.lock.release()
            try:
                await asyncio.sleep(delay)
            finally:
                await self.lock.acquire()
            delay = min(delay * 2, 60)

    async def _finish_saved(self, token):
        """The fenced write landed: ok, the marker cleared and the backoff reset in one write (review r11
        item 3), then run on the token."""
        self.finish_id = None
        self._commit_ok(self.acct.get("rev") or 0)
        if self.on_token is not None:
            await self.on_token(token)

    async def _same_values_rev(self, cred_gen):
        """After a fenced write came back cred_changed: the new save's cred_rev when it holds the same email and
        password as this finish (a same-value save), else None (new values, a read failure or a newer finish)."""
        try:
            email, password, cred_rev = await self._vcall(self.vault.creds)
        except Exception as exc:
            log.info("credential read after cred_changed failed: %s", type(exc).__name__)
            return None
        if cred_gen != self.cred_gen or not (email and password) or not cred_rev:
            return None
        if self._mac(email, password) != self.cred_mac:
            return None
        return cred_rev

    def _fp_key(self):
        key = self.store.data.get("fp_key")
        if not key:
            key = _rand.token_hex(32)
            self.store.commit(lambda d: d.__setitem__("fp_key", key))
        return key

    async def _save_failed(self):
        """save_until passed with no confirmed write: one signed_out push (occurrence in the marker first)."""
        occ = (self.store.data.get("pending") or {}).get("occurrence_id") or _rand.token_hex(8)
        self.token = None
        self.finish_id = None
        self.expired_out, self.expired_since = False, None
        if self.on_signed_out is not None:
            await self.on_signed_out()
        intent = self._intent("signed_out", occ)
        # The outcome, its push intent and the marker's removal in one commit (review r11): a restart before it
        # reconciles the marker again and pushes once; one after it finds no marker.
        self._set(also=lambda d: d.__setitem__("pending", None), state="needs_mfa", mfa_reason="signed_out",
                  last_error="", occurrence_id=occ, lost_rev=None, push=intent)
        self._fire(intent)

    def _fp_matches(self, value, fp):
        try:
            tok = json.loads(value).get("refresh_token") or ""
        except (ValueError, AttributeError):
            return False
        return hmac.compare_digest(fingerprint(self._fp_key(), tok), fp)

    async def close(self):
        for t in list(self.tasks):
            t.cancel()
        await self._drop_attempt()
