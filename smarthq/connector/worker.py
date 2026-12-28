"""The connector's background work (plan v16.3 §1.1–§1.5, §2, §3.3, §4.4).

One thread runs an asyncio loop. On it: the sign-in (:mod:`.signin`), the read-only websocket client
(:mod:`.client`), the ordered queue of vendor messages and the laundry engine (:mod:`.engine`). Blocking
broker calls (``mine``, ``register``, ``report``, ``signal`` and the outbox) run one at a time on a second,
single-thread executor, so the loop never waits on the hub and the hub calls never interleave.
"""
import asyncio
import collections
import concurrent.futures
import functools
import logging
import os
import threading
import time

from bdh_sdk import appliances as ap

from . import decode as d
from . import guard, texts
from .client import WS_AUTHORITY, ReadOnlyClient, Revoked
from .engine import Engine
from .outbox import Outbox
from .signin import SAVE_LOST_ERROR, Account
from .store import Store

log = logging.getLogger(__name__)

SOURCE = "smarthq"
TYPE, EXT = "laundry/1", "smarthq.laundry/1"
TICK_S = 5
MINE_S = 30
REGISTER_S = 600
REREPORT_S = 300
OUTBOX_S = 1
CRED_POLL_S = 60
CLIENT_BACKOFF_S = (30, 60, 120, 300)
HOOK_GRACE_S = 2.0


class Worker:
    def __init__(self, *, store=None, vault=None, hub=None, appliances=None, session_kw=None,
                 ws_authority=WS_AUTHORITY, client_cls=ReadOnlyClient, mono=time.monotonic, wall=time.time):
        self.store = store or Store()
        self.ap = appliances or ap
        self.session_kw = dict(session_kw or {})
        self.ws_authority = ws_authority
        self.client_cls = client_cls
        self.mono, self.wall = mono, wall
        self.loop = None
        self.thread = None
        self.io = concurrent.futures.ThreadPoolExecutor(1, thread_name_prefix="smarthq-io")
        self.engine = Engine(clock=mono, wall=wall)
        self.engine.removed = set(self.store.data.get("removed") or ())
        self.engine.last_finished = {s: r.get("last_finished_at") for s, r in self.store.data["runs"].items()
                                     if r.get("last_finished_at")}
        self.account = Account(self.store, vault, session_kw=self.session_kw, mono=mono, wall=wall,
                               on_token=self._on_token, on_signed_out=self._stop_client,
                               notify=self._notify_signin, machines=self._account_machines)
        self.outbox = Outbox(self.store, hub, wall=wall, account=self.account.fence,
                             signin_current=self._signin_current, fault_current=self._fault_current)
        self.queue = None
        self.client = None
        self.client_task = None
        self.refs = None           # the last mine(): [ApplianceRef] or None
        self.signals = {}          # serial -> active fault code
        self.conn_account = None   # the cred_mac of the current websocket connection
        self.inv_account = self.store.data.get("inventory_account")  # whose machine list engine.machines is
        self.tasks = []
        self.ready = threading.Event()
        self.stopping = False

    # -- lifecycle -------------------------------------------------------------------------------------
    def start(self):
        if self.thread is not None:
            return self
        self.thread = threading.Thread(target=self._run, name="smarthq-worker", daemon=True)
        self.thread.start()
        self.ready.wait(10)
        return self

    def _run(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.queue = asyncio.Queue()
        self.ready.set()
        self.loop.create_task(self._main())
        self.loop.run_forever()

    def call(self, coro, timeout):
        """Run ``coro`` on the worker's loop from another thread and wait for it."""
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            return fut.result(timeout)
        except concurrent.futures.TimeoutError:
            fut.cancel()
            raise

    async def _main(self):
        try:
            await self.account.start()
        except Exception as exc:
            log.warning("sign-in start failed: %s", type(exc).__name__)
        await self._refresh_bindings()
        for coro in (self._consume(), self._every(TICK_S, self._tick), self._every(MINE_S, self._refresh_bindings),
                     self._every(REGISTER_S, self._register_all), self._every(REREPORT_S, self._rereport),
                     self._every(OUTBOX_S, self._outbox_tick), self._every(CRED_POLL_S, self.account.poll)):
            self.tasks.append(self.loop.create_task(coro))

    async def stop(self):
        self.stopping = True
        for t in self.tasks:
            t.cancel()
        await self._stop_client()
        await self.account.close()

    async def _every(self, seconds, fn):
        while True:
            await asyncio.sleep(seconds)
            try:
                await fn()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("%s failed: %s", getattr(fn, "__name__", "timer"), type(exc).__name__)

    async def _io(self, fn, *a, **kw):
        return await self.loop.run_in_executor(self.io, lambda: fn(*a, **kw))

    # -- the websocket client ------------------------------------------------------------------------
    async def _on_token(self, token):
        """A refresh token for these credentials: (re)start the client with it."""
        if self.client is not None and self.client._refresh_token == token and self.client_task is not None \
                and not self.client_task.done():
            return
        await self._stop_client()
        if self.stopping:
            return
        self.client_task = self.loop.create_task(self._run_client(token))

    async def _stop_client(self):
        client, task = self.client, self.client_task
        self.client, self.client_task = None, None
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(task), 10)
            except BaseException:
                pass
        self.engine.gap()

    async def _run_client(self, token):
        step = 0
        me = asyncio.current_task()
        while not self.stopping and self.client_task is me:
            session, _ = guard.make_session(log=collections.deque(maxlen=50), **self.session_kw)
            client = self.client_cls(refresh_token=token, queue=self.queue, on_token=self.account.rotated,
                                     ws_authority=self.ws_authority, ssl_context=self.session_kw.get("ssl_context"),
                                     refresh_gate=self.account.refresh_gate, account=self.account.cred_mac)
            prev = self.client
            if prev is not None and prev._refresh_token == token and prev.account == client.account:
                # The same session carries over: while a rotated token is unsaved, a new client reconnects on
                # the in-memory access token instead of rotating again (lead ruling b).
                client._access_token = prev._access_token
                client._token_expiration_time = prev._token_expiration_time
            elif (held := self.account.access_for(token)) is not None:
                # The first client after a sign-in starts on that grant's access token (memory only, review r4
                # item 1): if the token couldn't be saved, it runs on this session instead of looking expired.
                client._access_token, client._token_expiration_time = held
            if prev is not None and prev.account == client.account:
                # GE's hold on refreshing outlives the client (review r3 item 3).
                client.next_refresh_at, client.refresh_step = prev.next_refresh_at, prev.refresh_step
            self.client = client
            revoked, wait = False, 0
            try:
                await client.async_get_credentials(session)
                step = 0
                await client.async_run_client()
                revoked = isinstance(getattr(client, "_last_error", None), Revoked)
            except Revoked:
                revoked = True
            except asyncio.CancelledError:
                await session.close()
                raise
            except Exception as exc:
                # Only GE's refusal of the refresh token (Revoked) signs out; 429, 5xx, other 4xx, the
                # network and timeouts are transient and back off (§1.4).
                wait = getattr(exc, "retry_after", None) or 0
                log.info("websocket client stopped: %s", type(exc).__name__)
            finally:
                if not session.closed:
                    await session.close()
            if self.client_task is not me or self.stopping:
                return
            # The same token reconnects after the backoff: runs are held (#11) unless GE refused it.
            self.engine.gap(hold=not revoked, why="client restart")
            if revoked:
                log.info("refresh token refused: signed out")
                self.client, self.client_task = None, None
                await self.account.revoked()
                return
            await asyncio.sleep(max(CLIENT_BACKOFF_S[min(step, len(CLIENT_BACKOFF_S) - 1)], wait))
            step += 1
            token = self.account.token or token

    # -- the queue -------------------------------------------------------------------------------------
    async def _consume(self):
        while True:
            entry = await self.queue.get()
            try:
                await self.handle(entry)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("queue entry %s failed: %s", entry[0], type(exc).__name__)

    async def handle(self, entry):
        kind, e = entry[0], self.engine
        if kind == "conn":
            out = e.connected(entry[1])
            self.conn_account = entry[2] if len(entry) > 2 else None
            if self.conn_account != self.inv_account and (e.machines or self.inv_account is not None):
                self._forget_inventory()
        elif kind == "gap":
            out = e.gap(hold=True, why=entry[2] if len(entry) > 2 else "drop") if entry[1] == e.conn else []
        elif kind == "frame":
            e.frame(entry[1])
            out = []
        elif kind == "list":
            if entry[1] != e.conn or self.conn_account != self.account.cred_mac:
                out = []           # a list from an old connection or another account's token
            else:
                if self.inv_account != self.conn_account:
                    self._forget_inventory()
                    self.inv_account = self.conn_account
                    self.store.commit(lambda dd: dd.__setitem__("inventory_account", self.inv_account))
                out = e.on_list(entry[1], entry[2])
                self._remember_nicknames()
        elif kind == "snapshot":
            out = e.on_snapshot(entry[1], entry[2], entry[3])
        elif kind == "delta":
            out = e.on_delta(*entry[1:])
        else:
            out = []
        await self.act(out)

    async def act(self, actions):
        for a in actions:
            what = a[0]
            if what == "snapshot":
                c = self.client
                if c is not None:
                    try:
                        await c.request_snapshot(a[1])
                    except Exception as exc:
                        log.info("snapshot request failed: %s", type(exc).__name__)
            elif what in ("report", "unknown"):
                await self._report(a[1])
            elif what == "removed":
                serial = a[1]
                self.store.commit(lambda dd: dd["removed"].append(serial) if serial not in dd["removed"] else None)
                await self._io(self.outbox.drop_serial, serial, "removed from the account")
            elif what == "finish":
                await self._finish(a[1])
            elif what == "fault":
                if self._inventory_current():
                    await self._io(self.outbox.fault, dict(a[1], account=self.account.fence()))
            elif what == "signal":
                await self._signal(a[1], a[2])
            elif what == "recycle":
                c = self.client
                if c is not None:
                    await c.recycle()

    async def _finish(self, f):
        if not self._inventory_current():
            log.info("finish dropped: machine list from other credentials")
            return
        f = dict(f, account=self.account.fence())
        serial = f["serial"]

        def run_update(dd):
            run = dd["runs"].setdefault(serial, {})
            run["last_finished_at"] = f["finished_at"]
        await self._io(self.outbox.finish, f, also=run_update)

    # -- the hub ---------------------------------------------------------------------------------------
    def _key(self, serial):
        for r in self.refs or ():
            if r.local_id == serial:
                return r.key
        return None

    async def _refresh_bindings(self):
        refs = await self._io(self.ap.mine)
        if refs is None:
            return
        old = {r.local_id: r.binding_gen for r in self.refs or () if r.local_id}
        self.refs = [r for r in refs if r.local_id]
        gens = {r.local_id: r.binding_gen for r in self.refs}
        for serial, gen in old.items():
            if gens.get(serial) != gen:
                await self._io(self.outbox.drop_serial, serial, "rebound or disconnected")
        await self.act(self.engine.set_bindings(gens))

    def _inventory_current(self):
        """engine.machines came from the signed-in account's own machine list (review item 6)."""
        return bool(self.account.cred_mac) and self.inv_account == self.account.cred_mac

    def _forget_inventory(self):
        self.engine.forget_inventory()
        self.outbox.drop_account()
        self.signals.clear()
        self.inv_account = None
        if hasattr(self, "_registered"):
            del self._registered
        self.store.commit(lambda dd: (dd.__setitem__("nicknames", {}), dd.__setitem__("inventory_account", None)))

    async def _report(self, serial):
        if not self._inventory_current():
            return
        key = self._key(serial)
        if key is None:
            return  # Listen is off for this machine: nothing leaves (§0.5.3)
        r = self.engine.reading(serial)
        if r is None:
            return
        await self._io(self.ap.report, key, r[1], source=SOURCE)

    async def _rereport(self):
        for m in list(self.engine.machines.values()):
            if m.serial and self.engine.fresh(m):
                await self._report(m.serial)

    async def _signal(self, serial, code):
        if not self._inventory_current():
            return
        key = self._key(serial)
        if key is None:
            self.signals.pop(serial, None)
            return
        if code is None:
            old = self.signals.pop(serial, None)
            if old is None:
                return
            sig = ap.Signal(old, ap.LAUNDRY_FAULT, ap.CHECK, False, "")
        else:
            self.signals[serial] = code
            sig = ap.Signal(code, ap.LAUNDRY_FAULT, ap.CHECK, True, texts.SIGNAL_TEXT[code],
                            guest_text=texts.SIGNAL_GUEST)
        await self._io(self.ap.signal, key, sig)

    def _names(self):
        """serial -> the default registration name (§2): the nickname if set and unique, else
        ``Laundry machine {serial}`` (ux.md v5.8 b: the kind is never named)."""
        ms = [m for m in self.engine.machines.values() if m.serial and m.kind]
        counts = collections.Counter(m.nickname.strip().casefold() for m in ms if m.nickname.strip())
        out = {}
        for m in ms:
            nick = m.nickname.strip()
            out[m.serial] = nick if nick and counts[nick.casefold()] == 1 else \
                texts.machine_name(m.serial)
        return out

    def _epoch(self):
        """Which account the inventory and the credentials belong to right now."""
        return (self.account.cred_mac, self.inv_account, self.account.fence())

    async def _register_all(self):
        if not self._inventory_current():
            return
        # Each registration is awaited, and the account can change meanwhile (review round 2, item 6): the
        # epoch is captured once and checked again before every dispatch.
        epoch = self._epoch()
        names = self._names()
        for m in list(self.engine.machines.values()):
            if not m.serial or not m.kind or m.serial in self.engine.removed:
                continue
            if self._epoch() != epoch or not self._inventory_current():
                log.info("registration stopped: the account changed")
                return
            identity = {"brand": "GE", "serial": m.serial}
            model = d.ascii_erd(m.values.get(d.MODEL))
            if model:
                identity["model"] = model
            name = names[m.serial][:getattr(ap, "MAX_TITLE", 60)]
            res = await self._io(self.ap.register, m.serial, TYPE, name, identity, EXT)
            if res is not None and getattr(res, "status", "") == "refused":
                log.info("registration refused: %s", res.reason)

    def _remember_nicknames(self):
        nick = {m.serial: m.nickname for m in self.engine.machines.values() if m.serial}
        if nick != self.store.data.get("nicknames"):
            self.store.commit(lambda dd: dd.__setitem__("nicknames", nick))
        removed = sorted(self.engine.removed)
        if removed != sorted(self.store.data.get("removed") or ()):
            self.store.commit(lambda dd: dd.__setitem__("removed", removed))

    async def _tick(self):
        await self.act(self.engine.tick())
        if self.engine.machines and not hasattr(self, "_registered") and self._inventory_current():
            self._registered = True
            await self._register_all()

    async def _outbox_tick(self):
        await self._io(self.outbox.tick)

    # -- for the account and the outbox ----------------------------------------------------------------
    def _account_machines(self):
        if not self._inventory_current():
            return []          # never stamp another account's inventory with this account's revision
        return sorted(m.serial for m in self.engine.machines.values()
                      if m.serial and m.kind and m.serial not in self.engine.removed)

    def _notify_signin(self, reason, occurrence_id, cred_mac, retry_at, at=None):
        self.loop.run_in_executor(self.io, functools.partial(self.outbox.signin, reason, occurrence_id, cred_mac,
                                                             retry_at, at=at))

    def _signin_current(self, reason, occurrence_id):
        acct = self.store.data["account"]
        state = acct.get("state")
        cur = state
        if state == "needs_mfa":
            # save_lost is needs_mfa + signed_out + save_failed on the wire (SDK 0.68.0 has no save_lost code).
            cur = "save_lost" if acct.get("last_error") == SAVE_LOST_ERROR else "signed_out"
        return cur == reason and acct.get("occurrence_id") == occurrence_id

    def _fault_current(self, serial, fault_id):
        m = self.engine.by_serial(serial)
        return m is not None and m.fault is not None and m.fault["id"] == fault_id


_worker = None
_lock = threading.Lock()


def get():
    global _worker
    with _lock:
        if _worker is None:
            _worker = Worker()
        return _worker


def start():
    """The app's startup hook: start the worker once per process."""
    if os.environ.get("SMARTHQ_DISABLED") == "1":
        return None
    return get().start()
