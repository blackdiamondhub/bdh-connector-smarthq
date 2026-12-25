"""Refresh-token handling against a fake GE (plan v16.4 §1.4): only a 401 or a 400 ``invalid_grant`` is a
revocation; 429, 5xx, other 4xx and the network are transient and never lead to a password sign-in. One
rotated token may wait for its vault write at a time, across proactive refresh and reconnect."""
import asyncio
import time

from smarthq.connector import client as cl
from smarthq.connector import guard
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
        orig = c._get_retry_delay
        c._get_retry_delay = lambda: min(orig(), 0.01)
        self.assertTrue(await c._async_wait_and_refresh())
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


class GateTests(RefreshBase):
    """The Account's refresh gate: a rotated token whose vault write keeps failing blocks the next grant
    (proactive or reconnect) until it is saved, so there is never a second unsaved rotation."""

    async def signed_in(self):
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "ok")
        return a

    async def test_failing_vault_blocks_the_next_rotation_then_one_retry_saves(self):
        a = await self.signed_in()
        writes = len(self.vault.writes)
        pw = self.fake.count("/oauth2/g_authenticate")
        self.vault.fail_writes = 10 ** 6
        from smarthq.connector import signin as si
        old, si.ROTATE_RETRY_S = si.ROTATE_RETRY_S, 0.05
        try:
            c = self.client(gate=a.refresh_gate, on_token=a.rotated)
            await c.async_get_credentials(self.session())          # rotation 1: the write fails
            self.assertEqual(a.unsaved, "RT-SECRET-2")
            self.assertFalse(a.saved.is_set())
            retry = a.retry_task
            self.assertIsNotNone(retry)
            grants = len(self.grants())
            # A proactive refresh and a reconnect both wait at the gate: no grant leaves.
            pro = asyncio.ensure_future(c._proactive_refresh_and_rotate())
            c._get_retry_delay = lambda: 0.0
            rec = asyncio.ensure_future(c._async_wait_and_refresh())
            await asyncio.sleep(0.4)
            self.assertEqual(len(self.grants()), grants, "no rotation while one is unsaved")
            self.assertIs(a.retry_task, retry, "one retry task, never a second")
            self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw)
            # A second rotated() call with the same failing vault doesn't spawn another writer.
            await a.rotated("RT-SECRET-2")
            self.assertIs(a.retry_task, retry)
            self.vault.fail_writes = 0
            await asyncio.wait_for(retry, 2)
            self.assertTrue(a.saved.is_set())
            self.assertIsNone(a.unsaved)
            await asyncio.wait_for(asyncio.gather(pro, rec), 5)
            self.assertEqual(self.fake.count("/oauth2/g_authenticate"), pw, "no password sign-in")
            self.assertGreater(len(self.vault.writes), writes)
        finally:
            si.ROTATE_RETRY_S = old

    async def test_sign_out_opens_the_gate(self):
        a = await self.signed_in()
        self.vault.fail_writes = 10 ** 6
        await a.rotated("RT-SECRET-2")
        self.assertFalse(a.saved.is_set())
        self.vault.fail_writes = 0
        await a.revoked()
        self.assertTrue(a.saved.is_set())
        self.assertIsNone(a.retry_task)

    async def test_expiry_reconnect_with_saved_token_is_one_grant(self):
        a = await self.signed_in()
        c = self.client(gate=a.refresh_gate, on_token=a.rotated)
        await c.async_get_credentials(self.session())
        self.assertTrue(a.saved.is_set())
        self.assertEqual(len(self.grants()), 1)
        self.assertEqual(a.token, "RT-SECRET-2")
