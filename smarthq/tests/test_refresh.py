"""Refresh-token handling against a fake GE (plan v16.4 §1.4): only a 401 or a 400 ``invalid_grant`` is a
revocation; 429, 5xx, other 4xx and the network are transient and never lead to a password sign-in. One
rotated token may wait for its vault write at a time, across proactive refresh and reconnect."""
import asyncio
import datetime
import json
import time

from smarthq.connector import client as cl
from smarthq.connector import guard
from smarthq.connector import signin as si
from smarthq.tests import fakege as fg
from smarthq.tests.test_signin import Base


class RefreshBase(Base):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.sessions = []
        self.rotations = []

    async def asyncTearDown(self):
        for s in self.sessions:
            await s.close()
        await super().asyncTearDown()

    def session(self):
        s, _ = guard.make_session(**self.srv.session_kw())
        self.sessions.append(s)
        return s

    def client(self, gate=None, on_token=None):
        async def rotated(tok):
            self.rotations.append(tok)

        kw = self.srv.session_kw()
        c = cl.ReadOnlyClient(refresh_token="RT-SECRET-1", queue=asyncio.Queue(), on_token=on_token or rotated,
                              ssl_context=kw["ssl_context"], refresh_gate=gate)
        c._retry_interval, c._max_retry_interval = 0.01, 0.05
        return c

    def grants(self):
        return [b for p, b in self.fake.bodies if p == "/oauth2/token" and b.get("grant_type") == "refresh_token"]


class ClassifyTests(RefreshBase):
    async def grant(self, reply):
        self.fake.refresh = [reply]
        return await cl.refresh_grant(self.session(), "RT-SECRET-1")

    async def test_only_401_and_invalid_grant_are_revocations(self):
        for reply in (401, 400):
            with self.subTest(reply=reply):
                with self.assertRaises(cl.Revoked):
                    await self.grant(reply)

    async def test_everything_else_is_transient(self):
        for reply in (429, 500, 503, "400other", "no_token"):
            with self.subTest(reply=reply):
                with self.assertRaises(cl.Transient) as cm:
                    await self.grant(reply)
                self.assertNotIsInstance(cm.exception, cl.Revoked)
        self.fake.refresh = [429]
        with self.assertRaises(cl.Transient) as cm:
            await cl.refresh_grant(self.session(), "RT-SECRET-1")
        self.assertEqual(cm.exception.retry_after, 7, "Retry-After is honoured")

    async def test_network_failure_is_transient(self):
        await self.srv.stop()
        try:
            with self.assertRaises(cl.Transient):
                await cl.refresh_grant(self.session(), "RT-SECRET-1")
        finally:
            self.srv = fg.Server()
            await self.srv.start()
            self.fake = self.srv.fake

    async def test_success(self):
        tok = await self.grant(200)
        self.assertEqual(tok["refresh_token"], "RT-SECRET-2")


class ClientTests(RefreshBase):
    async def test_429_on_start_is_transient_with_no_password_sign_in(self):
        self.fake.refresh = [429]
        c = self.client()
        with self.assertRaises(cl.Transient) as cm:
            await c.async_get_credentials(self.session())
        self.assertNotIsInstance(cm.exception, cl.Revoked)
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), 0)
        self.assertEqual(self.rotations, [])
        with self.assertRaises(cl.Transient):         # inside GE's Retry-After: no grant (review r3 item 3)
            await c.async_get_credentials(c._session)
        self.assertEqual(len(self.grants()), 1)
        c.next_refresh_at = 0.0                        # the hold is over
        await c.async_get_credentials(c._session)
        self.assertEqual(self.rotations, ["RT-SECRET-2"], "one rotation once GE answers")
        self.assertEqual(len(self.grants()), 2)
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), 0)

    async def test_revoked_on_start_never_tries_a_password(self):
        self.fake.refresh = [400]
        c = self.client()
        with self.assertRaises(cl.Revoked):
            await c.async_get_credentials(self.session())
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), 0)
        self.assertEqual(self.fake.count("/oauth2/auth"), 0)

    async def test_websocket_credentials_4xx_is_transient(self):
        self.fake.wss = [401]
        c = self.client()
        with self.assertRaises(cl.Transient) as cm:
            await c.async_get_credentials(self.session())
        self.assertNotIsInstance(cm.exception, cl.Revoked)
        self.assertEqual(c._get_retry_delay(), 9.0, "Retry-After sets the reconnect wait")

    async def test_reconnect_retries_429_without_escalating(self):
        c = self.client()
        await c.async_get_credentials(self.session())
        self.fake.refresh = [429, 503]
        c.retry_after = None
        c._token_expiration_time = datetime.datetime.now() - datetime.timedelta(seconds=1)
        orig, waits = c._get_retry_delay, []

        def delay():                                   # waits out the hold instantly, recording its length
            waits.append(orig())
            c.next_refresh_at = 0.0
            return 0.01
        c._get_retry_delay = delay
        self.assertTrue(await c._async_wait_and_refresh())
        self.assertGreaterEqual(max(waits), 6, "the reconnect waits for GE's Retry-After")
        self.assertIsNone(c._last_error)
        self.assertEqual(len(self.grants()), 4)
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), 0)

    async def test_reconnect_revoked_is_the_only_sign_out(self):
        c = self.client()
        await c.async_get_credentials(self.session())
        self.fake.refresh = [401]
        c._get_retry_delay = lambda: 0.0
        with self.assertRaises(cl.Revoked):
            await c._async_wait_and_refresh()
        self.assertIsInstance(c._last_error, cl.Revoked)

    async def test_proactive_429_leaves_no_error(self):
        c = self.client()
        await c.async_get_credentials(self.session())
        self.fake.refresh = [429]
        await c._proactive_refresh_and_rotate()
        self.assertIsNone(c._last_error)
        self.assertFalse(c._reconnect_immediately)


class KeepAliveTests(RefreshBase):
    """Review round 2, item 2: a proactive refresh that fails transiently keeps the socket pinged and
    schedules the next try after the backoff and any Retry-After; it recovers with one rotation."""

    class Client(cl.ReadOnlyClient):
        @property
        def available(self):
            return self.up

        async def _send_ping(self):
            self.pings += 1

        async def _close_socket(self, *, clear=False, quiet=False):
            self.up = False

    def client(self, gate=None, on_token=None):
        async def rotated(tok):
            self.rotations.append(tok)

        kw = self.srv.session_kw()
        c = self.Client(refresh_token="RT-SECRET-1", queue=asyncio.Queue(), on_token=on_token or rotated,
                        ssl_context=kw["ssl_context"], refresh_gate=gate)
        c.up, c.pings = True, 0
        return c

    async def test_a_429_keeps_pinging_honours_retry_after_then_recovers(self):
        c = self.client()
        await c.async_get_credentials(self.session())
        self.assertEqual(len(self.grants()), 1)
        c._token_expiration_time = datetime.datetime.now() + datetime.timedelta(seconds=20)  # inside the buffer
        self.fake.refresh = [429]
        loop = asyncio.get_running_loop()
        task = asyncio.ensure_future(c._keep_alive(0.01))
        await asyncio.sleep(0.3)
        self.assertFalse(task.done(), "a transient failure doesn't end the keepalive")
        self.assertEqual(len(self.grants()), 2, "one try, not one per ping")
        self.assertGreater(c.pings, 5, "the socket is still pinged")
        self.assertGreaterEqual(c.next_refresh_at - loop.time(), 6, "Retry-After 7 s is honoured")
        self.assertTrue(c.up)
        self.assertIsNone(c._last_error)
        self.assertIsNone(c.retry_after, "spent by the keepalive, not added to a reconnect wait")
        c.next_refresh_at = 0.0                                  # the wait is over
        await asyncio.wait_for(task, 2)
        self.assertEqual(len(self.grants()), 3)
        self.assertEqual(self.rotations, ["RT-SECRET-2", "RT-SECRET-2"][:len(self.rotations)])
        self.assertTrue(c._reconnect_immediately)
        self.assertEqual(c._gap_why, "refresh", "the rotation's gap is tagged, so its runs are held (#11)")
        self.assertFalse(c.up, "rotated: the socket is recycled on the new token")
        self.assertIsNone(c._last_error)
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), 0)

    async def test_backoff_without_retry_after_doubles(self):
        c = self.client()
        await c.async_get_credentials(self.session())
        c._token_expiration_time = datetime.datetime.now() + datetime.timedelta(seconds=20)
        self.fake.refresh = [503, 503]
        loop = asyncio.get_running_loop()
        old = cl.PROACTIVE_RETRY_S
        cl.PROACTIVE_RETRY_S = 0.1
        try:
            task = asyncio.ensure_future(c._keep_alive(0.01))
            await asyncio.sleep(0.05)
            self.assertEqual(len(self.grants()), 2)
            self.assertAlmostEqual(c.next_refresh_at - loop.time(), 0.1, delta=0.06)
            await asyncio.sleep(0.12)
            self.assertEqual(len(self.grants()), 3)
            self.assertAlmostEqual(c.next_refresh_at - loop.time(), 0.2, delta=0.06)
            await asyncio.wait_for(task, 2)                     # the third try succeeds
            self.assertEqual(len(self.grants()), 4)
        finally:
            cl.PROACTIVE_RETRY_S = old

    async def test_a_socket_drop_inside_the_retry_after_hold_does_not_grant_early(self):
        # Review r3 item 3: the hold lives on the client (and carries to the next one), not in the keepalive.
        c = self.client()
        await c.async_get_credentials(self.session())
        c._token_expiration_time = datetime.datetime.now() + datetime.timedelta(seconds=20)
        self.fake.refresh = [429]
        task = asyncio.ensure_future(c._keep_alive(0.01))
        await asyncio.sleep(0.1)
        self.assertEqual(len(self.grants()), 2)
        c.up = False                                   # the socket drops inside the 7 s hold
        await asyncio.wait_for(task, 2)
        c.up = True
        self.assertTrue(await c._async_wait_and_refresh(), "the reconnect reuses the valid session")
        self.assertEqual(len(self.grants()), 2, "no grant before Retry-After")
        c._token_expiration_time = datetime.datetime.now() - datetime.timedelta(seconds=1)
        with self.assertRaises(cl.Transient) as cm:   # expired: wait out the hold, still no grant
            await c._async_refresh_oauth2_token()
        self.assertGreater(cm.exception.retry_after, 5)
        self.assertEqual(len(self.grants()), 2)
        nxt = self.client()                            # the worker's next client keeps the hold
        nxt._session = c._session
        nxt.next_refresh_at, nxt.refresh_step = c.next_refresh_at, c.refresh_step
        nxt._token_expiration_time = c._token_expiration_time
        with self.assertRaises(cl.Transient):
            await nxt._async_refresh_oauth2_token()
        self.assertEqual(len(self.grants()), 2)
        c.next_refresh_at = 0.0                        # the hold is over: one grant
        await c._async_refresh_oauth2_token()
        self.assertEqual(len(self.grants()), 3)
        self.assertEqual(c.next_refresh_at, 0.0)

    async def test_a_revocation_ends_the_keepalive_with_the_error(self):
        c = self.client()
        await c.async_get_credentials(self.session())
        c._token_expiration_time = datetime.datetime.now() + datetime.timedelta(seconds=20)
        self.fake.refresh = [401]
        await asyncio.wait_for(c._keep_alive(0.01), 2)
        self.assertIsInstance(c._last_error, cl.Revoked)
        self.assertFalse(c.up)


class GateTests(RefreshBase):
    """Lead rulings b and 3, review r3 item 1, r4 item 2: while a rotated token's vault write keeps failing,
    a reconnect reuses the in-memory session (no grant) and only another rotation is blocked. The signed-in
    card shows save_pending, then save_failed after 10 min, with no push. Once the access token has expired
    too the account is in save_lost (one "Laundry alerts paused" push, nothing to tap), nothing is refreshed,
    and a write that lands later resumes it with no push. No password sign-in at any point."""

    async def signed_in(self):
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "ok")
        self.pw = self.fake.count("/oauth2/g_authenticate")
        return a

    async def unsaved(self, a, retry_s=3600):
        """A client whose first rotation couldn't be saved (the vault keeps failing)."""
        self.vault.fail_writes = 10 ** 6
        self.old_retry, si.ROTATE_RETRY_S = si.ROTATE_RETRY_S, retry_s
        self.addCleanup(setattr, si, "ROTATE_RETRY_S", self.old_retry)
        c = self.client(gate=a.refresh_gate, on_token=a.rotated)
        await c.async_get_credentials(self.session())
        self.assertEqual(a.unsaved, "RT-SECRET-2")
        self.assertEqual(len(self.grants()), 1)
        c._get_retry_delay = lambda: 0.01
        return c

    async def test_a_reconnect_during_the_failure_reuses_the_session(self):
        a = await self.signed_in()
        c = await self.unsaved(a)
        retry = a.retry_task
        self.assertIsNotNone(retry)
        for _ in range(3):
            self.assertTrue(await c._async_wait_and_refresh())
        self.assertEqual(len(self.grants()), 1, "no second rotation while one is unsaved")
        self.assertEqual(self.fake.count("/v1/websocket"), 4, "but the socket reconnects each time")
        self.assertIsNone(c._last_error)
        self.assertIs(a.retry_task, retry, "one writer, never a second")
        await a.rotated("RT-SECRET-2")
        self.assertIs(a.retry_task, retry)
        self.assertEqual(a.account_state("c1").state, "ok")
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw)

    async def test_the_card_error_starts_at_ten_minutes(self):
        a = await self.signed_in()
        now = [1000.0]
        a.mono = lambda: now[0]
        await self.unsaved(a)
        st = a.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", "save_pending"))
        now[0] += 599
        self.assertEqual(a.account_state("c1").last_error, "save_pending")
        now[0] += 1
        st = a.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", "save_failed"))
        self.assertEqual(self.pushes, [], "a signed-in warning, no push")

    async def test_expiry_with_the_vault_failing_signs_out_once_then_resumes_after_the_save(self):
        a = await self.signed_in()
        stops = []
        a.on_signed_out = lambda: asyncio.sleep(0, stops.append(1))
        c = await self.unsaved(a, retry_s=0.05)
        c._token_expiration_time = datetime.datetime.now() - datetime.timedelta(seconds=1)
        for _ in range(5):                             # every reconnect and keepalive check asks again
            self.assertEqual(a.refresh_gate(c.access_valid()), "blocked")
        rec = asyncio.ensure_future(c._async_wait_and_refresh())
        await asyncio.sleep(0.4)
        self.assertFalse(rec.done(), "the reconnect waits; nothing refreshed")
        self.assertEqual(len(self.grants()), 1)
        st = a.account_state("c1")
        self.assertEqual((st.state, st.mfa_reason, st.last_error), ("needs_mfa", "signed_out", "save_failed"))
        self.assertEqual((st.challenge, st.mfa_stage), ("", ""), "save_lost: nothing to tap")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"], "one push, however often it is checked")
        self.assertEqual(stops, [1])
        self.assertEqual(sum("laundry alerts paused" in line for line in self.cap.lines), 1, "logged once")
        self.vault.fail_writes = 0                     # the hub can write again
        await asyncio.wait_for(rec, 5)
        for _ in range(50):
            if a.state() == "ok":
                break
            await asyncio.sleep(0.02)
        self.assertIsNone(a.unsaved)
        self.assertEqual(a.state(), "ok", "the saved token resumes the account")
        self.assertEqual(self.tokens[-1], "RT-SECRET-2")
        self.assertEqual(len(self.grants()), 2, "one rotation once the first is saved")
        self.assertEqual(a.account_state("c1").last_error, "")
        self.assertEqual(len(self.pushes), 1, "no second push on recovery")
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw, "no password sign-in")

    async def lost(self, give_up_s=3600):
        """save_lost: the vault keeps failing and the in-memory access token has run out."""
        old = si.SAVE_LOST_GIVE_UP_S
        si.SAVE_LOST_GIVE_UP_S = give_up_s
        self.addCleanup(setattr, si, "SAVE_LOST_GIVE_UP_S", old)
        a = await self.signed_in()
        c = await self.unsaved(a, retry_s=0.05)
        c._token_expiration_time = datetime.datetime.now() - datetime.timedelta(seconds=1)
        self.assertEqual(a.refresh_gate(c.access_valid()), "blocked")
        for _ in range(50):
            if a.save_lost() and self.pushes:
                break
            await asyncio.sleep(0.02)
        self.assertTrue(a.save_lost())
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])
        return a, c

    async def test_a_send_during_save_lost_makes_no_ge_request(self):
        # Review r4 item 2: while the writer owns recovery no challenge is issued, and a stale tap (a challenge
        # from an older card, or a made-up one) is refused before any password or two-step request.
        a, _ = await self.lost()
        self.forget_passwords()
        old = a._challenge("c1", "mfa", "send")          # a tab that still holds an earlier Send code card
        self.assertEqual(a.account_state("c1").challenge, "")
        n, pw = self.ge_requests(), self.fake.count("/oauth2/g_authenticate")
        for ch in (old, "f" * 32):
            for action in ("mfa_send", "mfa_verify", "accept"):
                res = await a.accept(ch, "c1", time.monotonic() + 20, action, code=fg.GOOD)
                self.assertEqual(res.outcome, "stale", action)
        self.assertEqual((await a._send(time.monotonic() + 20)).outcome, "stale")
        await a._auto_signin(reason="signed_out")
        await a.poll()
        self.assertEqual(self.ge_requests(), n, "no GE request of any kind")
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw)
        self.assertEqual(self.account_paths(), [])
        self.assertTrue(a.save_lost())
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])

    async def test_save_lost_then_the_writer_gives_up_is_signed_out_with_one_more_push(self):
        a, _ = await self.lost(give_up_s=0.2)
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        st = a.account_state("c1")
        self.assertEqual((st.state, st.mfa_reason, st.last_error), ("needs_mfa", "signed_out", ""))
        self.assertTrue(st.challenge, "the ordinary signed-out card can Send")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertIsNone(a.unsaved)
        self.assertIsNone(a.retry_task)
        self.forget_passwords()
        pw = self.fake.count("/oauth2/g_authenticate")
        # The given-up rotated token's last write may still land for WRITE_FENCE_S: no password sign-in until
        # then, a tapped one included (review r14 item 1). Send says busy until the fence ends.
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "busy")
        self.assertEqual(res.retry_at, a.acct.get("write_fence"))
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw, "no sign-in inside the fence")
        # The card shows the wait instead of a Send code that would fail (lead ruling on r14).
        self.assertEqual(a.account_state("c1").hold_until, a.acct.get("write_fence"))
        self.after_fence()
        # Past the fence the write is still unsettled until a poll has read the vault (review r15): still busy.
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "busy")
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw)
        self.assertTrue(a.account_state("c1").hold_until)
        await a.poll()                                # confirmed absent
        self.assertIsNone(a.account_state("c1").hold_until)
        await self.tap(a, "mfa_send")
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw + 1, "Send signs in again")
        self.assertEqual(len(self.pushes), 2)

    async def test_a_given_up_token_that_commits_inside_the_fence_is_reused_without_a_password(self):
        # Review r15: the writer gives up with no marker, Send is busy, the rotated token commits inside the
        # fence. After the fence the poll reads the vault and resumes on it: no password POST, no further push.
        a, _ = await self.lost(give_up_s=0.2)
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual(a.state(), "needs_mfa")
        self.forget_passwords()
        pw = self.fake.count("/oauth2/g_authenticate")
        self.assertEqual((await self.tap(a, "mfa_send")).outcome, "busy")
        rev = a.acct.get("write_fence_rev")
        self.assertTrue(rev)
        self.land(a.record_name, a.cred_mac, rev)     # the given-up write commits inside the fence
        self.after_fence()
        self.assertEqual((await self.tap(a, "mfa_send")).outcome, "busy", "not before the poll has read")
        await a.poll()
        st = a.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", ""))
        self.assertEqual(a.token, "RT-SECRET-2")
        self.assertEqual(self.tokens[-1], "RT-SECRET-2")
        self.assertEqual(a.acct.get("rev"), rev)
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw, "no password POST")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        await a.poll()
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw)

    async def test_save_lost_then_ge_rejects_the_held_token_is_signed_out(self):
        a, _ = await self.lost()
        await a.revoked()
        st = a.account_state("c1")
        self.assertEqual((st.state, st.mfa_reason, st.last_error), ("needs_mfa", "signed_out", ""))
        self.assertTrue(st.challenge)
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw, "no automatic password sign-in")

    async def test_save_lost_across_a_restart_is_signed_out_with_one_more_push(self):
        a, _ = await self.lost()
        await a.close()
        self.after_fence()
        b = self.account()
        await b.start()
        st = b.account_state("c1")
        self.assertEqual((st.state, st.mfa_reason, st.last_error), ("needs_mfa", "signed_out", ""))
        self.assertTrue(st.challenge)
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw)

    async def test_a_restart_in_save_lost_inside_the_write_fence_waits_for_the_writers_last_write(self):
        # Review r13: the writer's last write was still on its way when the process died. A restart inside the
        # fence that reads nothing newer stays save_lost (no signed_out); the write lands and the poll resumes.
        a, _ = await self.lost()
        lost_rev, name, mac = a.acct.get("lost_rev"), a.record_name, a.cred_mac
        await a.close()
        self.vault.fail_writes = 0
        b = self.account()
        await b.start()
        self.assertTrue(b.save_lost())
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])
        self.vault.data[name] = json.dumps({"cred_mac": mac, "refresh_token": "RT-SECRET-2", "saved_at": 1})
        self.vault.revs[name] = lost_rev + 1
        await b.poll()
        st = b.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", ""))
        self.assertEqual(b.token, "RT-SECRET-2")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw)

    async def rotation_in_flight_then_restart(self, past_fence=False):
        """Signed in at rev R; the rotated token's write (R+1) failed in transit, so it may still land; the
        process dies and a new one starts on the same store and vault (which holds R)."""
        a = await self.signed_in()
        await self.unsaved(a)
        r, name, mac = a.acct.get("rev"), a.record_name, a.cred_mac
        self.assertEqual(a.acct.get("write_fence_rev"), r + 1, "the fence holds the revision it covers")
        self.assertEqual(self.vault.revs[name], r)
        await a.close()
        self.vault.fail_writes = 0
        if past_fence:
            self.after_fence()
        self.forget_passwords()
        self.n, self.pw, self.ntok = self.ge_requests(), self.fake.count("/oauth2/g_authenticate"), len(self.tokens)
        b = self.account()
        await b.start()
        return b, r, name, mac

    def land(self, name, mac, rev, token="RT-SECRET-2"):
        """The write that was in flight commits now."""
        self.vault.data[name] = json.dumps({"cred_mac": mac, "refresh_token": token, "saved_at": 1})
        self.vault.revs[name] = rev

    async def test_a_restart_on_an_older_token_inside_the_write_fence_waits_for_the_newer_write(self):
        # Review r14 item 1: a restart reads R while the write of R+1 is unresolved. R is not used (GE has
        # retired it), so no grant and no password sign-in; the poll waits; R+1 lands and the account resumes on
        # it with no GE request at all.
        b, r, name, mac = await self.rotation_in_flight_then_restart()
        self.assertIsNone(b.token, "the older token isn't activated inside the fence")
        self.assertEqual(len(self.tokens), self.ntok, "nothing handed to the client")
        await b.poll()
        await b.poll()
        self.assertIsNone(b.token)
        self.assertEqual(self.ge_requests(), self.n, "no GE request while the newer write may still land")
        self.land(name, mac, r + 1)
        await b.poll()
        st = b.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", ""))
        self.assertEqual(b.token, "RT-SECRET-2")
        self.assertEqual(self.tokens[-1], "RT-SECRET-2")
        self.assertEqual(b.acct.get("rev"), r + 1)
        self.assertEqual(self.ge_requests(), self.n)
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw, "no password sign-in")
        self.assertEqual(self.pushes, [], "no push")

    async def test_a_refused_token_inside_the_write_fence_reads_the_vault_before_any_password_sign_in(self):
        # Review r14 item 1: GE refuses the refresh (invalid_grant) while a newer token's write is unsettled.
        # Inside the fence nothing signs in; the vault is read again, and the newer token, once it lands, is used.
        b, r, name, mac = await self.rotation_in_flight_then_restart()
        b.token, b.retry_resume = "RT-SECRET-1", None  # as if b had run on R (an older build, or before this fix)
        await b.revoked()
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw, "no password sign-in in the fence")
        self.assertEqual(b.state(), "starting")
        await b.poll()
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw)
        self.land(name, mac, r + 1)
        await b.poll()
        self.assertEqual((b.state(), b.token), ("ok", "RT-SECRET-2"))
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw, "resumed from the vault")
        self.assertEqual(self.pushes, [])

    async def test_a_refused_token_reads_the_vault_after_the_fence_before_signing_in(self):
        # Review r14 item 1: the newer write lands late, inside the fence but after the last poll that ran in it.
        # The first thing after the fence is a vault read, which finds it: no password sign-in at all.
        b, r, name, mac = await self.rotation_in_flight_then_restart()
        b.token, b.retry_resume = "RT-SECRET-1", None  # as if b had run on R
        await b.revoked()
        await b.poll()
        self.land(name, mac, r + 1)
        self.after_fence()
        await b.poll()
        self.assertEqual((b.state(), b.token), ("ok", "RT-SECRET-2"))
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw, "the vault, not the password")
        self.assertEqual(self.pushes, [])

    async def test_a_refused_token_whose_newer_write_never_lands_signs_in_once_after_the_fence(self):
        # Review r14 item 1, the other end: the newer write never lands. After the fence one vault read settles
        # it and the connector signs in with the password once (signed_out: no code is needed here).
        b, r, name, mac = await self.rotation_in_flight_then_restart()
        b.token, b.retry_resume = "RT-SECRET-1", None
        await b.revoked()
        await b.poll()
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw)
        self.after_fence()
        await b.poll()
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw + 1, "one password sign-in")
        self.assertEqual(b.state(), "ok")
        self.assertEqual(b.acct.get("rev"), r + 1)
        await b.poll()
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw + 1)

    async def test_a_write_that_commits_after_the_fence_costs_one_sign_in_and_nothing_sticks(self):
        # Review r14 item 2, the accepted beta risk (#592 ruling 8080911406, hub #595): the write of R+1 commits
        # after its 120 s fence. The restart past the fence reads R and runs on it; GE refuses R; the late R+1
        # is there by then, but nothing says it is newer than what the account knows, so: one extra password
        # sign-in, whose own write goes past the late one (R+2). Ok at the end, nothing pending or stuck.
        b, r, name, mac = await self.rotation_in_flight_then_restart(past_fence=True)
        self.assertEqual((b.state(), b.token), ("ok", "RT-SECRET-1"), "R is used once the fence has passed")
        self.assertEqual(b.acct.get("write_fence_rev"), 0, "the post-fence read settled the fence")
        self.land(name, mac, r + 1)                   # the late commit
        await b.revoked()                             # GE: invalid_grant for R
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw + 1, "one extra password sign-in")
        st = b.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", ""))
        self.assertEqual(b.acct.get("rev"), r + 2, "its write went past the late one")
        self.assertEqual(self.vault.revs[name], r + 2)
        self.assertIsNone(b.retry_resume)
        self.assertFalse(b.retry_auto)
        self.assertIsNone(self.store.data.get("pending"))
        await b.poll()
        await b.poll()
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), self.pw + 1, "and no more")
        self.assertEqual(b.state(), "ok")

    async def test_a_save_lost_restart_waits_for_a_newer_write_in_its_fence(self):
        # Review r14 item 1 at save_lost: the vault holds a token newer than lost_rev, but a still newer write is
        # unresolved (white-box: its fenced revision). The restart doesn't activate the older one; it resumes on
        # the newer one once it lands, with no GE request.
        a, _ = await self.lost()
        lost_rev, name, mac = a.acct.get("lost_rev"), a.record_name, a.cred_mac
        a._set(write_fence_rev=lost_rev + 2, write_fence=self.wall() + 120)
        await a.close()
        self.vault.fail_writes = 0
        self.land(name, mac, lost_rev + 1, token="RT-SECRET-2")
        n, ntok = self.ge_requests(), len(self.tokens)
        b = self.account()
        await b.start()
        self.assertNotEqual(b.state(), "ok", "lost_rev + 1 isn't final while lost_rev + 2 may land")
        self.assertIsNone(b.token)
        self.assertEqual(len(self.tokens), ntok)
        self.land(name, mac, lost_rev + 2, token="RT-SECRET-3")
        await b.poll()
        st = b.account_state("c1")
        self.assertEqual((st.state, st.last_error, b.token), ("ok", "", "RT-SECRET-3"))
        self.assertEqual(self.ge_requests(), n)

    async def test_a_restart_after_the_writer_committed_but_before_recovery_resumes_ok(self):
        # Review r5 item 1: the rotated token is written while save_lost is still on record (recovery hasn't
        # flipped it to ok yet). A restart in that window reads the vault and resumes on the saved token.
        a, _ = await self.lost()
        rev0 = a.acct.get("lost_rev")
        self.assertIsInstance(rev0, int)

        async def not_yet():
            return None
        a._resume_saved = not_yet                      # hold the window open
        self.vault.fail_writes = 0
        for _ in range(100):
            if (a.acct.get("rev") or 0) > rev0:
                break
            await asyncio.sleep(0.02)
        self.assertGreater(a.acct.get("rev"), rev0, "the writer committed")
        self.assertTrue(a.save_lost(), "still save_lost on record")
        await a.close()
        n, pw = self.ge_requests(), self.fake.count("/oauth2/g_authenticate")
        b = self.account()
        await b.start()
        st = b.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", ""))
        self.assertEqual(b.token, "RT-SECRET-2")
        self.assertEqual(self.tokens[-1], "RT-SECRET-2")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"], "no signed_out push")
        self.assertEqual(self.ge_requests(), n)
        self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw)

    async def test_rotation_recovery_has_no_durable_half_state(self):
        # Review r6 item 1, both recovery paths: live (_resume_saved) and after a restart (_reconcile_lost).
        # Each clears lost_rev and sets ok in one write, so a restart at any write resumes ok.
        a, _ = await self.lost()
        docs = self.capture_writes()
        self.vault.fail_writes = 0
        for _ in range(100):
            if a.state() == "ok" and not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        await a.close()
        await self.check_docs(docs)

    async def test_restart_reconcile_has_no_durable_half_state(self):
        a, _ = await self.lost()

        async def not_yet():
            return None
        a._resume_saved = not_yet
        self.vault.fail_writes = 0
        for _ in range(100):
            if (a.acct.get("rev") or 0) > a.acct.get("lost_rev"):
                break
            await asyncio.sleep(0.02)
        await a.close()
        docs = self.capture_writes()
        b = self.account()
        await b.start()                                  # _reconcile_lost resumes on the saved token
        self.assertEqual(b.state(), "ok")
        await b.close()
        await self.check_docs(docs)

    async def check_docs(self, docs):
        self.assertTrue(docs)
        for doc in docs:
            acct = doc["account"]
            self.assertFalse(acct.get("last_error") == si.SAVE_LOST_ERROR and acct.get("lost_rev") is None,
                             "save_lost on disk without its lost_rev")
            b, pushed = await self.restart_from(doc)
            self.assertEqual(b.state(), "ok", "a restart at this write resumes ok")
            self.assertEqual(pushed, [], "and pushes nothing")
            await b.close()

    async def test_save_lost_entry_with_a_restart_before_the_outbox_write_pushes_once(self):
        # Review r6: the save_lost entry push has its intent in the same write; a restart before the outbox
        # took it replays it once (the vault read fails, so the restart stays save_lost).
        self.crash_before_outbox = True
        a = await self.signed_in()
        c = await self.unsaved(a, retry_s=0.05)
        c._token_expiration_time = datetime.datetime.now() - datetime.timedelta(seconds=1)
        self.assertEqual(a.refresh_gate(c.access_valid()), "blocked")
        for _ in range(50):
            if a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertTrue(a.save_lost())
        self.assertEqual(self.pushes, [])
        self.assertEqual(self.store.data["account"]["push"]["reason"], "save_lost")
        await a.close()
        self.crash_before_outbox = False
        for _ in range(2):
            self.vault.fail_records = 1
            b = self.account()
            await b.start()
            self.assertTrue(b.save_lost())
            await b.close()
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])
        self.assertIsNone(self.store.data["account"].get("push"))

    async def test_a_pushed_state_with_a_restart_before_the_outbox_write_pushes_once(self):
        # The general rule, for _enter's pushes: GE rejecting the token signs out with its intent committed.
        a = await self.signed_in()
        n = len(self.pushes)
        a._set_hold("too_many", 3600)                    # so the sign-out is _enter's, not a new sign-in
        self.crash_before_outbox = True
        await a.revoked()
        self.assertEqual(a.state(), "needs_mfa")
        self.assertEqual(self.store.data["account"]["push"]["reason"], "signed_out")
        self.assertEqual(len(self.pushes), n)
        await a.close()
        self.crash_before_outbox = False
        for _ in range(2):
            b = self.account()
            await b.start()
            await b.close()
        self.assertEqual([p[0] for p in self.pushes[n:]], ["signed_out"])

    async def test_a_restart_in_save_lost_with_a_failed_vault_read_stays_save_lost(self):
        a, _ = await self.lost()
        await a.close()
        self.vault.fail_records = 1
        b = self.account()
        await b.start()
        self.assertTrue(b.save_lost())
        self.assertEqual(b.account_state("c1").challenge, "")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])
        self.after_fence()
        await b.poll()                                 # the next poll reads again: not saved, so signed out
        st = b.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("needs_mfa", ""))
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])

    async def test_a_card_with_a_challenge_never_carries_save_failed(self):
        # Lead ruling: save_lost is encoded as needs_mfa + signed_out + save_failed with no challenge, so an
        # ordinary (tappable) card must never carry save_failed, whatever the store holds.
        a = await self.signed_in()
        for state in ("needs_mfa", "needs_terms", "needs_consent", "mfa_locked", "bad_credentials", "refused"):
            for reason in ("signed_out", "first"):
                with self.subTest(state=state, reason=reason):
                    a._set(state=state, mfa_reason=reason, last_error="save_failed")
                    st = a.account_state("c1")
                    if st.challenge:
                        self.assertNotEqual(st.last_error, "save_failed")
                    if st.last_error == "save_failed":
                        self.assertEqual((st.state, st.mfa_reason, st.challenge, st.mfa_stage),
                                         ("needs_mfa", "signed_out", "", ""))
        a._set(state="needs_mfa", mfa_reason="signed_out", last_error="")
        st = a.account_state("c1")
        self.assertTrue(st.challenge)
        self.assertEqual(st.last_error, "")

    async def test_sign_out_opens_the_gate(self):
        a = await self.signed_in()
        self.vault.fail_writes = 10 ** 6
        await a.rotated("RT-SECRET-2")
        self.assertEqual(a.refresh_gate(False), "blocked")
        self.vault.fail_writes = 0
        await a.revoked()
        self.assertEqual(a.refresh_gate(False), "go")
        self.assertIsNone(a.retry_task)

    async def test_expiry_reconnect_with_saved_token_is_one_grant(self):
        a = await self.signed_in()
        c = self.client(gate=a.refresh_gate, on_token=a.rotated)
        await c.async_get_credentials(self.session())
        self.assertIsNone(a.unsaved)
        self.assertEqual(len(self.grants()), 1)
        self.assertEqual(a.token, "RT-SECRET-2")
