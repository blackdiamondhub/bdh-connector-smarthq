"""Sign-in against a fake GE (plan v16.3 §1.4, §1.7, §1.8.1, §1.8.6): request counts, limits, holds,
challenges, the fenced token save and restart reconcile. No test talks to the real GE."""
import asyncio
import concurrent.futures
import copy
import json
import logging
import os
import tempfile
import threading
import time
import unittest

from bdh_sdk.identity import HubUser

from smarthq import connector
from smarthq.connector import guard
from smarthq.connector import signin as si
from smarthq.connector.store import Store
from smarthq.tests import fakege as fg


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.srv = await fg.Server().start()
        self.fake = self.srv.fake
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "smarthq.json"))
        self.vault = fg.FakeVault()
        self.pushes, self.tokens = [], []
        self.skew = 0.0                       # the accounts' wall clock runs this far ahead (after_fence)
        self.cap = Capture()
        logging.getLogger().addHandler(self.cap)
        self.old_level = logging.getLogger().level
        logging.getLogger().setLevel(logging.DEBUG)

    async def asyncTearDown(self):
        for a in getattr(self, "accounts", []):
            await a.close()
        await self.srv.stop()
        logging.getLogger().removeHandler(self.cap)
        logging.getLogger().setLevel(self.old_level)
        blob = "\n".join(self.cap.lines)
        stored = ""
        if os.path.exists(self.store.path):
            with open(self.store.path, encoding="utf-8") as f:
                stored = f.read()
        for s in fg.SECRETS:
            self.assertNotIn(s, blob, "secret in the logs")
            self.assertNotIn(s, stored, "secret in the local store")

    def account(self):
        async def on_token(tok):
            self.tokens.append(tok)

        a = si.Account(self.store, self.vault, session_kw=self.srv.session_kw(), on_token=on_token,
                       notify=self.outbox_signin, wall=self.wall)
        self.accounts = getattr(self, "accounts", []) + [a]
        return a

    def wall(self):
        return time.time() + self.skew

    def after_fence(self):
        """Every token write sent so far is past its latest possible commit (review r13 item 1): a vault read
        from now on may show it absent."""
        self.skew += getattr(si, "WRITE_FENCE_S", 120) + 1

    def outbox_signin(self, reason, occ, cred_mac, retry_at, at=None):
        """Stands in for Outbox.signin: one item per (reason, occurrence), written in the same commit that takes
        the account's push intent. ``self.crash_before_outbox`` drops it, as a restart before the write would."""
        if getattr(self, "crash_before_outbox", False):
            return
        from smarthq.connector.outbox import take_push

        def mut(d):
            take_push(d, occ)
            key = f"signin:{reason}:{occ}"
            if key not in d["sent"]:
                d["sent"].append(key)
                return True
        if self.store.commit(mut):
            self.pushes.append((reason, occ, cred_mac, retry_at))

    def capture_writes(self):
        """Every durable write from now on, as written (each is a point a restart can land on)."""
        docs, orig = [], self.store._write

        def w(data):
            docs.append(copy.deepcopy(data))
            orig(data)
        self.store._write = w
        self.addCleanup(lambda: setattr(self.store, "_write", orig))
        return docs

    async def restart_from(self, doc, capture=None):
        """A restart that finds exactly ``doc`` on disk: a new Account on a store holding it. Returns the
        account and the pushes it caused. ``capture``: a list that receives every write of the new store."""
        path = os.path.join(self.tmp, f"restart{len(getattr(self, 'accounts', []))}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        saved, n = self.store, len(self.pushes)
        self.store = Store(path)
        if capture is not None:
            orig = self.store._write

            def w(data, orig=orig):
                capture.append(copy.deepcopy(data))
                orig(data)
            self.store._write = w
        try:
            b = self.account()
            await b.start()
        finally:
            self.store = saved
        return b, [p[0] for p in self.pushes[n:]]

    def ge_requests(self):
        return len(self.fake.seen)

    def account_paths(self):
        return [p for _, p in self.fake.seen if p.startswith("/account/")]

    def forget_passwords(self):
        self.store.commit(lambda d: d["limits"].__setitem__("passwords", []))

    async def mfa_ready(self):
        """Started, stopped at GE's two-step page, and the 10-minute password gap waived."""
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "needs_mfa")
        self.forget_passwords()
        return a

    def challenge(self, a):
        st = a.account_state("c1")
        self.assertTrue(st.challenge)
        return st

    async def tap(self, a, action, code=None, challenge=None, within=20):
        ch = challenge or self.challenge(a).challenge
        return await a.accept(ch, "c1", time.monotonic() + within, action, code)

    async def finished(self, a):
        if a.finish_task is not None:
            await a.finish_task


class AutomaticTests(Base):
    async def test_start_stops_at_two_step_without_asking_for_a_code(self):
        a = await self.mfa_ready()
        self.assertEqual(self.account_paths(), [], "no /account request may leave on the automatic path")
        self.assertEqual(len(self.fake.posts("/oauth2/g_authenticate")), 1)
        self.assertEqual(a.acct.get("mfa_reason"), "first")
        self.assertEqual(self.pushes, [], "a first sign-in isn't a signed-out push")

    async def test_no_two_step_signs_in_and_saves_fenced(self):
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "ok")
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        (name, rev, cred_rev), = self.vault.writes
        self.assertTrue(name.startswith("session_"))
        self.assertEqual((rev, cred_rev), (1, "c1"))
        self.assertEqual(self.account_paths(), [])

    async def test_restart_resumes_from_the_vault_with_zero_ge_requests(self):
        self.fake.mfa = False
        await self.account().start()
        before = self.ge_requests()
        b = self.account()
        await b.start()
        self.assertEqual(b.state(), "ok")
        self.assertEqual(self.ge_requests(), before)
        self.assertEqual(self.tokens[-1], "RT-SECRET-1")

    async def test_old_hub_stops_before_any_request(self):
        self.vault = fg.FakeVault(fenced=False)
        a = self.account()
        await a.start()
        self.assertTrue(a.unavailable)
        self.assertEqual(self.ge_requests(), 0)
        self.assertEqual(a.account_state("c1").state, "starting")
        self.assertEqual((await a.accept("x" * 32, "c1", time.monotonic() + 20, "mfa_send")).outcome, "stale")
        self.assertEqual(self.ge_requests(), 0)

    async def test_daily_password_budget_stops_the_gate(self):
        now = time.time()
        self.store.commit(lambda d: d["limits"].__setitem__("passwords", [now - 7200, now - 5000, now - 4000]))
        a = self.account()
        await a.start()
        self.assertEqual(self.ge_requests(), 0)

    async def test_wrong_password(self):
        self.fake.auth = "bad"
        a = self.account()
        await a.start()
        self.assertIn(a.state(), ("bad_credentials", "refused"))
        self.assertEqual(self.account_paths(), [])
        self.assertEqual(len(self.pushes), 1, "one push for the new occurrence")


class SendTests(Base):
    async def test_send_right_after_automatic_sign_in_is_too_soon(self):
        a = self.account()
        await a.start()
        before = self.ge_requests()
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "too_soon")
        self.assertGreater(res.retry_at, time.time() + 500)
        self.assertEqual(self.ge_requests(), before)

    async def test_send_then_verify_then_saved(self):
        a = await self.mfa_ready()
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "sent")
        self.assertEqual(self.fake.count(guard.CHOOSER_PATH), 1)
        self.assertEqual(len(self.fake.posts(guard.SEND_A_PATH)), 1)
        self.assertEqual(self.fake.posts(guard.SEND_B_PATH + "?emailType=MFA_VERIFICATION"),
                         [guard.SEND_B_PATH + "?emailType=MFA_VERIFICATION"])
        st = a.account_state("c1")
        self.assertEqual((st.state, st.mfa_stage), ("needs_mfa", "code"))
        self.assertGreater(st.resend_at, time.time())

        res = await self.tap(a, "mfa_verify", code="999-999")
        self.assertEqual(res.outcome, "wrong_code")
        self.assertEqual(a.account_state("c1").tries_left, 1)

        res = await self.tap(a, "mfa_verify", code=" 123 456 ")
        self.assertEqual(res.outcome, "finishing")
        await self.finished(a)
        self.assertEqual(a.state(), "ok")
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        self.assertEqual(len(self.fake.posts(guard.VERIFY_PATH)), 2)
        self.assertEqual(self.vault.writes[-1][1:], (1, "c1"))
        self.assertIsNone(self.store.data["pending"])

    async def test_a_challenge_is_spent_by_one_tap(self):
        a = await self.mfa_ready()
        ch = self.challenge(a).challenge
        other = a.account_state("c1").challenge
        self.assertNotEqual(ch, other, "every actionable read gets its own challenge")
        self.assertEqual((await self.tap(a, "mfa_send", challenge=ch)).outcome, "sent")
        n = self.ge_requests()
        self.assertEqual((await self.tap(a, "mfa_send", challenge=other)).outcome, "stale",
                         "the other tab's challenge was for the same GE step: spent with it")
        self.assertEqual((await self.tap(a, "mfa_send", challenge=ch)).outcome, "stale")
        self.assertEqual(self.ge_requests(), n)

    async def test_another_tab_reading_keeps_mine_valid(self):
        a = await self.mfa_ready()
        mine = self.challenge(a).challenge
        for _ in range(5):
            a.account_state("c1")
        self.assertEqual((await self.tap(a, "mfa_send", challenge=mine)).outcome, "sent")

    async def test_wrong_cred_rev_and_bad_format_send_nothing(self):
        a = await self.mfa_ready()
        n = self.ge_requests()
        ch = self.challenge(a).challenge
        self.assertEqual((await a.accept(ch, "c0", time.monotonic() + 20, "mfa_send")).outcome, "stale")
        self.assertEqual((await self.tap(a, "mfa_verify", code="12345")).outcome, "bad_format")
        self.assertEqual((await self.tap(a, "mfa_send", within=-1)).outcome, "stale")
        self.assertEqual(self.ge_requests(), n)

    async def test_verify_without_a_send_is_stale(self):
        a = await self.mfa_ready()
        n = self.ge_requests()
        st = a.account_state("c1")
        self.assertEqual(st.mfa_stage, "send")
        self.assertEqual((await self.tap(a, "mfa_verify", code=fg.GOOD)).outcome, "stale")
        self.assertEqual(self.ge_requests(), n)

    async def test_resend_waits_a_minute(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        n = self.ge_requests()
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "too_soon")
        self.assertEqual(self.ge_requests(), n)

    async def test_resend_reuses_the_attempt_no_new_password(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.store.commit(lambda d: d["account"]["episode"].__setitem__("resend_at", 0))
        pw = len(self.fake.posts("/oauth2/g_authenticate"))
        self.assertEqual((await self.tap(a, "mfa_send")).outcome, "sent")
        self.assertEqual(len(self.fake.posts("/oauth2/g_authenticate")), pw)
        self.assertEqual(len(self.fake.posts(guard.SEND_A_PATH)), 2)

    async def test_three_sends_per_episode(self):
        a = await self.mfa_ready()
        self.store.commit(lambda d: d["account"].__setitem__("episode", {"sends": 3, "codes": 0, "resend_at": 0}))
        n = self.ge_requests()
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "too_many")
        self.assertIsNotNone(res.retry_at)
        self.assertEqual(self.ge_requests(), n)
        # The hold is persisted: a restart still refuses.
        b = self.account()
        b.email, b.password = a.email, a.password
        self.assertEqual((await b.accept("x", "c1", time.monotonic() + 20, "mfa_send")).outcome, "stale")
        self.assertTrue(self.store.data["holds"].get("too_many"))

    async def test_daily_password_budget_on_tap(self):
        a = await self.mfa_ready()
        now = time.time()
        self.store.commit(lambda d: d["limits"].__setitem__("passwords", [now - 7200, now - 5000, now - 4000]))
        n = self.ge_requests()
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "daily_limit")
        self.assertAlmostEqual(res.retry_at, now - 7200 + 86400, delta=2)
        self.assertEqual(self.ge_requests(), n)

    async def test_ge_429_on_send_holds_busy_and_never_retries(self):
        a = await self.mfa_ready()
        self.fake.b = "429"
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "busy")
        self.assertGreater(res.retry_at, time.time() + 50)
        self.assertEqual(len(self.fake.posts(guard.SEND_B_PATH + "?emailType=MFA_VERIFICATION")), 1)
        n = self.ge_requests()
        self.assertEqual((await self.tap(a, "mfa_send")).outcome, "busy")
        self.assertEqual(self.ge_requests(), n)

    async def test_lost_answer_after_b_keeps_the_debit_and_no_code_form(self):
        a = await self.mfa_ready()
        self.fake.b = "slow"
        res = await self.tap(a, "mfa_send", within=2.5)
        self.assertEqual(res.outcome, "no_answer")
        self.assertEqual(a._episode()["sends"], 1, "the debit stands")
        self.assertEqual(len(self.store.data["limits"]["sends"]), 1)
        self.assertEqual(a.acct.get("last_error"), "no_answer")
        self.assertIsNone(a.attempt, "no code form is kept")
        st = a.account_state("c1")
        self.assertEqual((st.state, st.mfa_stage, st.last_error), ("needs_mfa", "send", "no_answer"))
        self.assertGreater(st.resend_at, time.time() + 50, "Send a new code waits for the cooldown")
        # Verify is unavailable: stale, nothing sent, no try counted.
        n = self.ge_requests()
        self.assertEqual((await self.tap(a, "mfa_verify", code=fg.GOOD)).outcome, "stale")
        self.assertEqual(self.ge_requests(), n)
        self.assertEqual(self.fake.posts(guard.VERIFY_PATH), [])
        self.assertEqual(a._episode()["codes"], 0)
        # A send before the cooldown is too soon, with nothing sent.
        self.assertEqual((await self.tap(a, "mfa_send")).outcome, "too_soon")
        self.assertEqual(self.ge_requests(), n)

    async def test_a_later_send_recovers_without_replaying_the_lost_b(self):
        a = await self.mfa_ready()
        self.fake.b = "slow"
        self.assertEqual((await self.tap(a, "mfa_send", within=2.5)).outcome, "no_answer")
        pw = len(self.fake.posts("/oauth2/g_authenticate"))
        b_path = guard.SEND_B_PATH + "?emailType=MFA_VERIFICATION"
        self.assertEqual(len(self.fake.posts(b_path)), 1)
        # The cooldown and the password gap have passed.
        self.store.commit(lambda d: d["account"]["episode"].__setitem__("resend_at", 0))
        self.forget_passwords()
        self.fake.b = "ok"
        n = self.ge_requests()
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "sent")
        new = [p for _, p in self.fake.seen[n:]]
        self.assertEqual([p.split("?")[0] for p in new if p.split("?")[0] != "/oauth2/auth"],
                         ["/oauth2/g_authenticate", guard.CHOOSER_PATH, guard.SEND_A_PATH, guard.SEND_B_PATH],
                         "a new attempt: password, chooser, A, then one new B")
        self.assertEqual(len(self.fake.posts("/oauth2/g_authenticate")), pw + 1)
        self.assertEqual(len(self.fake.posts(b_path)), 2)
        self.assertEqual(a._episode()["sends"], 2)
        self.assertEqual(a.account_state("c1").mfa_stage, "code")
        self.assertEqual((await self.tap(a, "mfa_verify", code=fg.GOOD)).outcome, "finishing")
        await self.finished(a)
        self.assertEqual(a.state(), "ok")

    async def test_no_answer_countdown_covers_the_password_gap(self):
        a = await self.mfa_ready()
        self.fake.b = "slow"
        await self.tap(a, "mfa_send", within=2.5)
        st = a.account_state("c1")
        self.assertGreater(st.resend_at, time.time() + 500, "the next send needs a password sign-in")
        self.store.commit(lambda d: d["account"]["episode"].__setitem__("resend_at", 0))
        n = self.ge_requests()
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "too_soon")
        self.assertAlmostEqual(res.retry_at, st.resend_at, delta=2)
        self.assertEqual(self.ge_requests(), n)

    async def test_a_failure_sends_no_b_and_debits_nothing(self):
        a = await self.mfa_ready()
        self.fake.a = "500"
        res = await self.tap(a, "mfa_send")
        self.assertEqual(res.outcome, "send_failed")
        self.assertEqual(self.fake.posts(guard.SEND_B_PATH + "?emailType=MFA_VERIFICATION"), [])
        self.assertEqual(self.store.data["limits"]["sends"], [])

    async def test_ge_lock_page(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.fake.c = "locked"
        res = await self.tap(a, "mfa_verify", code=fg.GOOD)
        self.assertEqual(res.outcome, "locked")
        self.assertEqual(a.state(), "mfa_locked")
        self.assertTrue(self.store.data["holds"].get("locked"))
        n = self.ge_requests()
        self.assertEqual(a.account_state("c1").challenge, "", "no challenge while GE's lock holds")
        res = await a.accept("0" * 32, "c1", time.monotonic() + 20, "mfa_send")
        self.assertEqual(res.outcome, "stale")
        self.assertEqual(self.ge_requests(), n)

    async def test_two_wrong_codes_end_the_episode(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.assertEqual((await self.tap(a, "mfa_verify", code="999999")).outcome, "wrong_code")
        res = await self.tap(a, "mfa_verify", code="999999")
        self.assertEqual(res.outcome, "too_many")
        self.assertIsNotNone(res.retry_at)
        n = self.ge_requests()
        self.assertEqual((await self.tap(a, "mfa_send")).outcome, "too_many")
        self.assertEqual(self.ge_requests(), n)


class SeamTests(Base):
    """Item 2 through the hub/runtime seam: ``connector.account`` / ``connector.accept`` on the worker loop."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        from smarthq.connector import worker
        self.a = await self.mfa_ready()
        loop = asyncio.get_running_loop()
        acct = self.a

        class Stub:
            """worker.Worker.call: the hook waits ``timeout`` (or ``cut``, a slow worker), then cancels."""
            account = acct
            cut = None

            def start(self):
                return self

            def call(self, coro, timeout):
                fut = asyncio.run_coroutine_threadsafe(coro, loop)
                try:
                    return fut.result(min(timeout, self.cut or timeout))
                except concurrent.futures.TimeoutError:
                    fut.cancel()
                    raise
        self.old = worker._worker
        self.stub = worker._worker = Stub()
        self.admin = HubUser("admin", is_staff=True, uid=1)

    async def asyncTearDown(self):
        from smarthq.connector import worker
        worker._worker = self.old
        await super().asyncTearDown()

    async def read(self):
        return await asyncio.to_thread(connector.account, self.admin, "c1")

    async def tap(self, challenge, action="mfa_send", code=None, within=20):
        return await asyncio.to_thread(connector.accept, challenge, self.admin, "c1",
                                       (time.time() + within) * 1000, action, code)

    async def test_two_tabs_get_different_challenges_one_tap_wins(self):
        one, two = (await self.read()).challenge, (await self.read()).challenge
        self.assertTrue(one and two)
        self.assertNotEqual(one, two)
        self.assertEqual((await self.tap(two)).outcome, "sent")
        n = self.ge_requests()
        self.assertEqual((await self.tap(one)).outcome, "stale")
        self.assertEqual(self.ge_requests(), n)

    async def test_refresh_after_a_spent_undelivered_tap(self):
        first = (await self.read()).challenge
        # The tap reaches the connector and spends the step, but its answer never gets back to the page.
        res = await self.tap(first)
        self.assertEqual(res.outcome, "sent")
        n = self.ge_requests()
        again = (await self.read()).challenge
        self.assertTrue(again)
        self.assertNotEqual(again, first, "a refresh gets a fresh challenge")
        self.assertEqual((await self.tap(first)).outcome, "stale", "the spent one never re-arms")
        self.assertEqual(self.ge_requests(), n, "a stale tap sends nothing")


    async def wait_for(self, path, n=1):
        for _ in range(200):
            if self.fake.count(path) >= n:
                return
            await asyncio.sleep(0.02)
        self.fail("no request to " + path)

    # -- review round 2, item 3: no challenge for a card whose step is in flight ----------------------
    async def test_a_second_tab_during_a_paused_send_gets_no_challenge(self):
        self.fake.b = "slow"
        tab1 = (await self.read()).challenge
        tap = asyncio.ensure_future(self.tap(tab1))
        await self.wait_for(guard.SEND_B_PATH)
        st = await self.read()                         # the second tab, while GE hasn't answered B
        self.assertEqual((st.state, st.challenge), ("starting", ""), "no challenge while the step moves")
        self.assertEqual((await tap).outcome, "sent")
        st = await self.read()
        self.assertEqual((st.state, st.mfa_stage), ("needs_mfa", "code"))
        self.assertTrue(st.challenge, "a fresh one once the tap has ended")

    async def test_a_challenge_for_another_stage_or_attempt_is_stale_before_anything_is_spent(self):
        ch = (await self.read()).challenge          # drawn for the send stage, no attempt
        n = self.ge_requests()
        real = self.a._mfa_stage
        self.a._mfa_stage = lambda: "code"
        try:
            self.assertEqual((await self.tap(ch)).outcome, "stale")
        finally:
            self.a._mfa_stage = real
        self.assertEqual(self.ge_requests(), n)
        self.a.attempt = type("A", (), {"id": "another", "stage": "send", "cred_gen": self.a.cred_gen,
                                        "created": self.a.mono(), "code_at": None})()
        try:
            self.assertEqual((await self.tap(ch)).outcome, "stale")
        finally:
            self.a.attempt = None
        self.assertEqual(self.ge_requests(), n)
        self.assertEqual(self.a._episode()["sends"], 0)
        self.assertEqual((await self.tap(ch)).outcome, "sent", "the challenge wasn't spent by the stale taps")

    # -- lead ruling Q3 i: a hook timeout is no_answer once a request may have left ---------------------
    async def test_a_timeout_before_anything_left_is_error(self):
        ch = (await self.read()).challenge
        n = self.ge_requests()
        await self.a.lock.acquire()               # the worker is busy: the tap can't start
        try:
            self.stub.cut = 0.3
            res = await self.tap(ch)
        finally:
            self.a.lock.release()
        self.assertEqual(res.outcome, "error")
        await asyncio.sleep(0.1)
        self.assertEqual(self.ge_requests(), n, "nothing was sent, and nothing is sent later")
        self.assertEqual(self.a._episode()["sends"], 0)

    async def test_a_timeout_after_b_left_is_no_answer_with_no_code_form(self):
        self.fake.b = "slow"
        self.stub.cut = 0.5
        res = await self.tap((await self.read()).challenge)
        self.assertEqual(res.outcome, "no_answer")
        await asyncio.sleep(0.1)
        b_path = guard.SEND_B_PATH + "?emailType=MFA_VERIFICATION"
        self.assertEqual(len(self.fake.posts(b_path)), 1)
        self.assertEqual(self.a._episode()["sends"], 1, "the debit stands")
        self.assertIsNone(self.a.attempt, "no code form is kept")
        self.stub.cut = None
        st = await self.read()
        self.assertEqual((st.state, st.mfa_stage, st.last_error), ("needs_mfa", "send", "no_answer"))
        n = self.ge_requests()
        self.assertEqual((await self.tap(st.challenge, "mfa_verify", code=fg.GOOD)).outcome, "stale")
        self.assertEqual((await self.tap((await self.read()).challenge)).outcome, "too_soon")
        self.assertEqual(self.ge_requests(), n, "no automatic resend, no Verify")

    async def test_a_timeout_after_verify_left_is_no_answer_and_keeps_the_code_row(self):
        self.assertEqual((await self.tap((await self.read()).challenge)).outcome, "sent")
        self.fake.c = "slow"
        self.stub.cut = 0.5
        res = await self.tap((await self.read()).challenge, "mfa_verify", code=fg.GOOD)
        self.assertEqual(res.outcome, "no_answer")
        await asyncio.sleep(0.1)
        self.stub.cut = None
        st = await self.read()
        self.assertEqual((st.state, st.mfa_stage, st.last_error), ("needs_mfa", "code", "no_answer"))
        self.assertEqual(self.a._episode()["codes"], 1)
        self.assertEqual(len(self.fake.posts(guard.VERIFY_PATH)), 1, "nothing retried")


class AcceptHopTests(Base):
    """Review round 2, item 4: a consent/terms POST that redirects to /oauth2/auth is pending until its walk
    ends on our callback (accepted) or on a form that gets its own tap."""

    def token_posts(self):
        return len(self.fake.posts("/oauth2/token"))

    async def at_terms(self):
        self.fake.mfa, self.fake.terms = False, True
        # The terms hop ends on the callback through a followed /oauth2/auth hop, where only a callback with our
        # state is taken (b3 ruling 1; the recorded state-less shape there is CallbackTests' refusal case).
        self.fake.callback = "echo"
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "needs_terms")
        self.assertEqual(self.token_posts(), 0)
        st = a.account_state("c1")
        self.assertEqual(st.purpose, "terms")
        return a, st.challenge

    async def test_a_hop_that_ends_on_our_callback_is_finishing_then_signed_in(self):
        a, ch = await self.at_terms()
        res = await self.tap(a, "accept", challenge=ch)
        self.assertEqual(res.outcome, "finishing", "not accepted before the walk validated anything")
        await self.finished(a)
        self.assertEqual(a.state(), "ok")
        self.assertEqual(self.token_posts(), 1)

    async def test_a_hop_that_fails_validation_never_exchanges(self):
        a, ch = await self.at_terms()
        self.fake.after_terms = "foreign"
        res = await self.tap(a, "accept", challenge=ch)
        self.assertEqual(res.outcome, "finishing")
        await self.finished(a)
        self.assertEqual(self.token_posts(), 0)
        self.assertNotEqual(a.state(), "ok")
        self.assertNotEqual(a.state(), "finishing")
        self.assertEqual(self.tokens, [])

    async def test_a_hop_to_a_consent_form_waits_for_its_own_tap(self):
        a, ch = await self.at_terms()
        self.fake.after_terms = "consent"
        res = await self.tap(a, "accept", challenge=ch)
        self.assertEqual(res.outcome, "finishing")
        await self.finished(a)
        self.assertEqual(a.state(), "needs_consent")
        self.assertEqual(self.fake.posts("/oauth2/code"), [], "the consent form isn't submitted by itself")
        self.assertEqual(self.token_posts(), 0)
        st = a.account_state("c1")
        self.assertEqual(st.purpose, "consent")
        res = await self.tap(a, "accept", challenge=st.challenge)
        self.assertEqual(res.outcome, "accepted")
        await self.finished(a)
        self.assertEqual(len(self.fake.posts("/oauth2/code")), 1)
        self.assertEqual(a.state(), "ok")


class CallbackTests(Base):
    """Item 1 and b3 (issue #7): the OAuth callback must be our own redirect URI with the state we sent, or,
    on the direct reply to this attempt's own Verify/Accept/password POST only, GE's recorded state-less
    shape (code, expires_in). Every rejected callback: zero token exchanges, zero vault writes."""

    BAD_MODES = ("foreign", "wrong_state", "empty_state", "error", "duplicate_code", "duplicate_state",
                 "unknown_key", "empty_code", "fragment", "port", "userinfo", "malformed")

    def token_posts(self):
        return len(self.fake.posts("/oauth2/token"))

    def assert_nothing_taken(self):
        self.assertEqual(self.token_posts(), 0, "no exchange for a callback we can't tie to us")
        self.assertEqual(self.vault.writes, [], "no vault write for a rejected callback")
        self.assertEqual(self.tokens, [])

    def rejected_lines(self, step):
        return [ln for ln in self.cap.lines if ln.startswith(step + " rejected:")
                or ("didn't match this attempt" in ln and step == "walk")]

    async def test_walk_refuses_a_foreign_or_unmatched_callback(self):
        for mode in self.BAD_MODES:
            with self.subTest(mode=mode):
                self.fake.mfa, self.fake.callback = False, mode
                self.store = Store(os.path.join(self.tmp, mode + ".json"))
                a = self.account()
                await a.start()
                self.assert_nothing_taken()
                self.assertEqual(a.state(), "refused")
                self.assertTrue(self.store.data["holds"].get("backoff"), "the automatic path backs off")
        self.assertEqual(len(self.rejected_lines("walk")), len(self.BAD_MODES), "one fixed-reason line each")

    async def test_walk_accepts_our_callback_echoed_or_recorded(self):
        for mode in ("recorded", "echo"):
            with self.subTest(mode=mode):
                self.fake.mfa, self.fake.callback = False, mode
                self.store = Store(os.path.join(self.tmp, mode + ".json"))
                n = self.token_posts()
                a = self.account()
                await a.start()
                self.assertEqual(a.state(), "ok")
                self.assertEqual(self.token_posts(), n + 1)
                self.assertTrue(self.fake.state, "the authorize request still carries a fresh state")

    async def test_code_post_takes_the_recorded_stateless_callback(self):
        """The live 08:10 Verify (M6): GE's real C reply, a direct 302 with code + expires_in, no state."""
        a = await self.mfa_ready()
        self.assertEqual((await self.tap(a, "mfa_send")).outcome, "sent")
        self.assertEqual(self.fake.callback, "recorded", "the fake's default is the recorded shape")
        res = await self.tap(a, "mfa_verify", code=fg.GOOD)
        self.assertEqual(res.outcome, "finishing")
        await self.finished(a)
        self.assertEqual(a.state(), "ok")
        self.assertEqual(self.token_posts(), 1)
        self.assertEqual(len(self.vault.writes), 1)

    async def test_code_post_takes_an_echoed_state(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.fake.callback = "echo"
        self.assertEqual((await self.tap(a, "mfa_verify", code=fg.GOOD)).outcome, "finishing")
        await self.finished(a)
        self.assertEqual((a.state(), self.token_posts()), ("ok", 1))

    async def test_code_post_refuses_a_rejected_callback(self):
        for mode in self.BAD_MODES:
            with self.subTest(mode=mode):
                self.store = Store(os.path.join(self.tmp, mode + ".json"))
                self.fake.callback = "recorded"
                a = await self.mfa_ready()
                self.assertEqual((await self.tap(a, "mfa_send")).outcome, "sent")
                self.fake.callback = mode
                res = await self.tap(a, "mfa_verify", code=fg.GOOD)
                self.assertEqual(res.outcome, "rejected")
                await self.finished(a)
                self.assert_nothing_taken()
                self.assertIsNone(a.attempt, "the attempt is dropped; nothing can finish it")
                self.assertEqual(a._episode()["codes"], 1, "the try stays debited")
                self.assertNotEqual(a.state(), "finishing")
        lines = self.rejected_lines("verify")
        self.assertEqual(len(lines), len(self.BAD_MODES), "one fixed-reason line per rejected Verify")
        for ln in lines:
            self.assertRegex(ln, r"^verify rejected: callback_refused \([a-z_]+; keys [a-z_,-]+\)$")

    async def test_a_stateless_callback_on_a_followed_hop_is_refused(self):
        """Terms accepted → GE hops through /oauth2/auth → the callback: a followed hop, so a state-less
        callback there is refused (b3 ruling 1); the echoed state still finishes."""
        self.fake.mfa, self.fake.terms = False, True
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "needs_terms")
        res = await self.tap(a, "accept", challenge=a.account_state("c1").challenge)
        self.assertEqual(res.outcome, "finishing")
        await self.finished(a)
        self.assert_nothing_taken()
        self.assertNotIn(a.state(), ("ok", "finishing"))
        self.assertTrue(any(ln.startswith("finish rejected: callback_refused on a followed hop (no_state;")
                            for ln in self.cap.lines))

    async def test_a_stateless_callback_on_the_direct_accept_reply_is_taken(self):
        """Consent tapped → POST /oauth2/code → 302 straight to the callback: the direct reply to the request
        that consumed the accept permit."""
        self.fake.mfa, self.fake.terms, self.fake.after_terms = False, True, "consent"
        self.fake.callback = "echo"   # the terms hop itself must carry our state to reach the consent page
        a = self.account()
        await a.start()
        await self.tap(a, "accept", challenge=a.account_state("c1").challenge)
        await self.finished(a)
        self.assertEqual(a.state(), "needs_consent")
        self.fake.callback = "recorded"
        res = await self.tap(a, "accept", challenge=a.account_state("c1").challenge)
        self.assertEqual(res.outcome, "accepted")
        await self.finished(a)
        self.assertEqual((a.state(), self.token_posts()), ("ok", 1))

    async def test_a_wrong_state_on_the_direct_accept_reply_is_refused(self):
        self.fake.mfa, self.fake.terms, self.fake.after_terms = False, True, "consent"
        self.fake.callback = "echo"
        a = self.account()
        await a.start()
        await self.tap(a, "accept", challenge=a.account_state("c1").challenge)
        await self.finished(a)
        self.fake.callback = "wrong_state"
        res = await self.tap(a, "accept", challenge=a.account_state("c1").challenge)
        self.assertEqual(res.outcome, "rejected")
        await self.finished(a)
        self.assert_nothing_taken()
        self.assertTrue(any(ln.startswith("accept rejected: callback_refused (wrong_state;")
                            for ln in self.cap.lines))

    async def test_credentials_saved_again_before_the_exchange(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        res = await self.tap(a, "mfa_verify", code=fg.GOOD)
        self.assertEqual(res.outcome, "finishing")
        a._set(cred_rev="c2")  # a save of the same values lands before the finish task runs
        await self.finished(a)
        self.assertEqual(self.token_posts(), 0, "no exchange for a finish whose credentials moved")
        self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.assertEqual(self.tokens, [])

    async def test_a_newer_finish_supersedes_an_older_one(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        res = await self.tap(a, "mfa_verify", code=fg.GOOD)
        self.assertEqual(res.outcome, "finishing")
        a.finish_id = "someone-else"
        await self.finished(a)
        self.assertEqual(self.token_posts(), 0)


class FinishTests(Base):
    def pw_posts(self):
        return len(self.fake.posts("/oauth2/g_authenticate"))

    async def test_credentials_change_before_the_save(self):
        # New values saved while the code was being exchanged: the token is for the old credentials, so it is
        # dropped, never stored, and the card leaves finishing for the new credentials' own path.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.save(password="a-new-password")
        res = await self.tap(a, "mfa_verify", code=fg.GOOD)
        self.assertEqual(res.outcome, "finishing")
        await self.finished(a)
        self.assertIsNone(a.token)
        self.assertEqual(self.tokens, [])
        self.assertEqual(self.vault.data, {})
        self.assertIsNone(self.store.data["pending"])
        pw = self.pw_posts()
        await a.poll()
        # The new credentials' own path: "starting" until the 10-minute password gap allows their sign-in.
        self.assertEqual((a.state(), a.acct.get("last_error")), ("starting", None))
        self.assertEqual(self.pw_posts(), pw, "the password gap still holds")
        self.assertEqual(a.acct.get("cred_rev"), self.vault.cred_rev)
        self.assertEqual(self.vault.data, {}, "nothing from the old credentials is ever stored")

    async def test_same_values_saved_during_the_exchange_signs_in(self):
        # #592 E4: the same password saved again while the code is being exchanged. The first fenced write
        # comes back cred_changed; the connector re-reads, sees the same values and writes once against the
        # new save. It used to stay on finishing for good.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.save()   # same values, new cred_rev
        res = await self.tap(a, "mfa_verify", code=fg.GOOD)
        self.assertEqual(res.outcome, "finishing")
        await self.finished(a)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        self.assertEqual([w[2] for w in self.vault.writes], ["c1", self.vault.cred_rev],
                         "one write against the old save, then exactly one against the new one")
        self.assertEqual(a.acct.get("cred_rev"), self.vault.cred_rev)
        self.assertIsNone(self.store.data["pending"])
        pw = self.pw_posts()
        for _ in range(3):
            await a.poll()
        self.assertEqual(a.state(), "ok")
        self.assertEqual(self.pw_posts(), pw, "no password sign-in follows")
        self.assertEqual(self.pushes, [])

    async def test_same_values_saved_but_the_second_write_fails(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.save()
        real, calls = self.vault.write, []

        def write(*args):
            calls.append(args)
            if len(calls) == 2:
                raise OSError("hub busy")
            return real(*args)
        self.vault.write = write
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await self.finished(a)
        self.assertEqual(len(calls), 2, "the write against the new save is tried once, not retried")
        self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.assertEqual(self.tokens, [])
        # The failed RPC may have landed, so the marker waits for the vault's answer at the next poll: here it
        # didn't land, and (once the write fence has passed) the marker goes with no push (a tap caused it).
        await a.poll()
        self.assertIsNotNone(self.store.data["pending"], "inside the write fence: the write may still land")
        self.after_fence()
        await a.poll()
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.assertEqual(self.pushes, [])

    async def test_same_values_saved_and_the_second_write_lands_with_its_reply_lost(self):
        # Found in the r11 review of the whole recovery logic: the one write against the new save landed but
        # its reply was lost. The marker is kept, so the next poll finds the token instead of dropping it.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.save()
        real, calls = self.vault.write, []

        def write(*args):
            calls.append(args)
            res = real(*args)
            if len(calls) == 2:
                raise OSError("reply lost")
            return res
        self.vault.write = write
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await self.finished(a)
        self.assertEqual(len(calls), 2)
        pw = self.pw_posts()
        await a.poll()   # (or the poll the finish spawned): the kept marker finds the landed token
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual((self.pushes, self.pw_posts()), ([], pw))

    async def test_finishing_without_a_finish_task_is_settled_by_the_next_poll(self):
        # The bound: finishing belongs to a live finish task; with none, the next 60 s poll leaves it.
        a = await self.mfa_ready()
        a._set(state="finishing", last_error="")
        a.finish_task = None
        pw = self.pw_posts()
        await a.poll()
        self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.assertEqual(self.pw_posts(), pw)
        self.assertEqual(self.pushes, [], "a tap caused it: no push")

    async def test_finishing_orphan_with_a_landed_write_reconciles_to_ok(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 99
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await asyncio.sleep(0.2)
        await a.poll()
        self.assertEqual(a.state(), "finishing", "a live finish task keeps finishing")
        marker = self.store.data["pending"]
        a.finish_task.cancel()
        await asyncio.sleep(0)
        self.vault.fail_writes = 0
        self.vault.data[marker["name"]] = json.dumps({"cred_mac": a.cred_mac, "refresh_token": "RT-SECRET-1",
                                                      "saved_at": 1})
        self.vault.revs[marker["name"]] = 1
        await a.poll()
        self.assertEqual(a.state(), "ok")
        self.assertIsNone(self.store.data["pending"])

    async def orphan_with_landed_write(self):
        """A finish whose write landed but whose task died before it knew (the marker is on disk)."""
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 99
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await asyncio.sleep(0.2)
        marker = self.store.data["pending"]
        a.finish_task.cancel()
        await asyncio.sleep(0)
        self.vault.fail_writes = 0
        self.vault.data[marker["name"]] = json.dumps({"cred_mac": a.cred_mac, "refresh_token": "RT-SECRET-1",
                                                      "saved_at": 1})
        self.vault.revs[marker["name"]] = 1
        self.assertEqual(a.state(), "finishing")
        return a

    async def test_orphan_never_activates_the_old_accounts_token_after_a_new_save(self):
        # Review r10 item 1: new credentials saved while an orphaned finish's write sits in the vault. The poll
        # applies the new credentials first; the old account's token never reaches on_token.
        a = await self.orphan_with_landed_write()
        old_mac = a.cred_mac
        self.vault.save(password="a-new-password")
        await a.poll()
        self.assertEqual(self.tokens, [], "the old account's token was used")
        self.assertNotEqual(a.cred_mac, old_mac)
        self.assertNotEqual(a.state(), "ok")
        self.assertNotEqual(a.state(), "finishing")
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual(a.acct.get("cred_rev"), self.vault.cred_rev)
        for _ in range(2):
            await a.poll()
        self.assertEqual(self.tokens, [])

    async def test_the_credential_read_runs_outside_the_lock(self):
        # Review r11 item 1: the read waits for the hub's install-row lock, which a tap holds while its hook
        # waits for this lock; reading under it would stall both. A read that raced a change is thrown away
        # (test_a_stale_poll_read_never_rolls_back_a_finish).
        a = await self.mfa_ready()
        held = []
        self.vault.between_reads = lambda v: held.append(a.lock.locked())
        await a.poll()
        self.assertTrue(held)
        self.assertFalse(any(held), "the poll read the credentials under the account lock")

    async def test_a_tap_holding_the_row_lock_is_not_stalled_by_a_poll_read(self):
        # Review r11 item 1, first interleaving: the hub's tap holds the install row while a poll's credential
        # read waits for it. The tap answers at once; the read goes on when the row is free.
        a = await self.mfa_ready()
        ch = self.challenge(a).challenge
        self.vault.row = threading.Lock()
        self.vault.row.acquire()                 # the hub's tap transaction
        poll = asyncio.ensure_future(a.poll())
        self.assertTrue(await asyncio.to_thread(self.vault.waiting.wait, 5), "the poll never reached the row")
        t0 = time.monotonic()
        try:
            res = await a.accept(ch, "c1", time.monotonic() + 8, "mfa_send", None)
        finally:
            self.vault.row.release()
        took = time.monotonic() - t0
        await asyncio.wait_for(poll, 10)
        self.assertEqual(res.outcome, "sent")
        self.assertLess(took, 2, f"the tap waited {took:.1f} s behind the poll's read")
        self.assertTrue(all(w < 5 for _, w in self.vault.row_waits), "a vault RPC hit the row lock timeout")

    async def test_a_tap_never_waits_behind_a_vault_write_held_up_by_its_own_row_lock(self):
        # Review r11 item 1, the other interleaving: tab A's verify starts the finish (account lock held, token
        # write waiting for the install row); tab B's tap holds that row while its hook waits for the account
        # lock. The tap gives up within TAP_VAULT_WAIT_S ("error": nothing sent), freeing the row, and the
        # finish's one write lands.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        tab_a, tab_b = self.challenge(a).challenge, self.challenge(a).challenge
        self.vault.row = threading.Lock()
        res = await a.accept(tab_a, "c1", time.monotonic() + 20, "mfa_verify", fg.GOOD)
        self.assertEqual(res.outcome, "finishing")
        self.vault.row.acquire()                 # tab B's tap transaction
        self.assertTrue(await asyncio.to_thread(self.vault.waiting.wait, 10), "the finish never reached the row")
        n = self.ge_requests()
        t0 = time.monotonic()
        try:
            res = await a.accept(tab_b, "c1", time.monotonic() + 9, "mfa_send", None)
        finally:
            self.vault.row.release()
        took = time.monotonic() - t0
        self.assertEqual(res.outcome, "error")
        self.assertLess(took, si.TAP_VAULT_WAIT_S + 1.5, f"the tap held the row for {took:.1f} s")
        await self.finished(a)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertEqual(len(self.vault.writes), 1, "the finish's write went through first time")
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        self.assertEqual(self.ge_requests(), n, "tab B sent nothing")

    async def test_a_cold_restart_with_the_broker_down_leaves_finishing_and_keeps_the_marker(self):
        # Review r11 item 2: finishing and the marker on disk, the broker down at boot. start() settles the
        # taskless finishing on its failure path, keeps the marker, and issues nothing the user can act on until
        # a read has checked the credentials; then recovery resumes the landed token.
        a = await self.orphan_with_landed_write()
        doc = copy.deepcopy(self.store.data)
        await a.close()
        self.vault.fail_reads = 3
        n = self.ge_requests()
        b, pushed = await self.restart_from(doc)
        for i in range(3):
            self.assertEqual((b.state(), b.acct.get("last_error")), ("needs_mfa", "finish_failed"))
            self.assertIsNotNone(b.store.data["pending"], "the marker is kept for a checked read")
            st = b.account_state("c1")
            self.assertEqual((st.state, st.challenge), ("starting", ""), "no challenge before the check")
            res = await b.accept("x" * 32, "c1", time.monotonic() + 5, "mfa_send", None)
            self.assertEqual(res.outcome, "stale")
            if i < 2:
                await b.poll()
        await b.poll()
        self.assertEqual((b.state(), b.acct.get("last_error")), ("ok", ""))
        self.assertIsNone(b.store.data["pending"])
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        self.assertEqual(pushed, [])
        self.assertEqual(self.pushes, [])
        self.assertEqual(self.ge_requests(), n, "no GE request, no password sign-in")

    async def test_a_restart_at_any_write_of_a_finish_or_a_recovery_resumes_ok(self):
        # Review r11 item 3a: ok, its record rev and the marker's removal are one commit, so no write leaves the
        # marker gone without ok (a restart there used to end at needs_mfa with the token in the vault).
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        docs = self.capture_writes()
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await self.finished(a)
        self.assertEqual(a.state(), "ok")
        await self.restart_at_each(docs)
        b = await self.orphan_with_landed_write_in_new_store()
        docs = self.capture_writes()
        await b.poll()
        self.assertEqual(b.state(), "ok")
        await self.restart_at_each(docs, from_marker=False)   # the marker was on disk before the first one
        self.assertEqual(self.pushes, [])

    async def restart_at_each(self, seq, from_marker=True):
        first = next(i for i, d in enumerate(seq) if d.get("pending")) if from_marker else 0
        self.assertTrue(seq[first:])
        for doc in seq[first:]:
            self.assertTrue(doc.get("pending") or doc["account"].get("state") == "ok",
                            "the marker gone without ok on disk")
            r, pushed = await self.restart_from(doc)
            self.assertEqual(r.state(), "ok", "a restart at this write resumes ok")
            self.assertEqual(pushed, [])
            await r.close()

    async def orphan_with_landed_write_in_new_store(self):
        self.store = Store(os.path.join(self.tmp, "second.json"))
        self.vault.data.clear()
        self.vault.revs.clear()
        self.vault.writes.clear()
        return await self.orphan_with_landed_write()

    async def test_a_same_value_save_then_a_restart_during_deferred_recovery_keeps_the_token(self):
        # Review r11 item 3b: the marker names the record (the email and password), not the save, so a same-value
        # save while recovery is deferred doesn't turn the landed token into a sign-out.
        a = await self.orphan_with_landed_write()
        self.vault.fail_records = 2
        await a.poll()
        self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.vault.save()                       # same values, new cred_rev
        await a.poll()
        self.assertEqual(a.acct.get("cred_rev"), self.vault.cred_rev)
        self.assertIsNotNone(self.store.data["pending"])
        doc = copy.deepcopy(self.store.data)
        await a.close()
        pw = self.pw_posts()
        b, pushed = await self.restart_from(doc)
        self.assertEqual((b.state(), b.acct.get("last_error")), ("ok", ""))
        self.assertEqual(b.token, "RT-SECRET-1")
        self.assertEqual(pushed, [])
        self.assertEqual(self.pw_posts(), pw)

    async def test_a_late_tap_after_recovery_sends_nothing(self):
        # Review r11 item 4: while recovery is owed no challenge is issued; one drawn anyway before (an older
        # build, a tab open from before) is retired with any MFA attempt when recovery restores ok.
        a = await self.orphan_with_landed_write()
        self.vault.fail_records = 1
        await a.poll()
        self.assertEqual(a.state(), "needs_mfa")
        st = a.account_state("c1")
        self.assertEqual((st.state, st.challenge), ("starting", ""), "a challenge while recovery is owed")
        owed = a._recovery_owed
        a._recovery_owed = lambda: False         # a challenge drawn before the marker was known
        try:
            ch = self.challenge(a).challenge
        finally:
            a._recovery_owed = owed
        await a.poll()
        self.assertEqual(a.state(), "ok")
        self.assertIsNone(a.attempt)
        n = self.ge_requests()
        res = await a.accept(ch, "c1", time.monotonic() + 5, "mfa_send", None)
        self.assertEqual(res.outcome, "stale")
        self.assertEqual(self.ge_requests(), n, "the late tap reached GE")
        self.assertEqual(a.state(), "ok")

    async def test_a_restart_at_any_write_of_a_failed_recovery_signs_out_exactly_once(self):
        # The failure outcome, its signed_out push intent and the marker's removal are one commit: a restart at
        # any write sends the one push, never zero and never two.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 99
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await asyncio.sleep(0.2)
        a.finish_task.cancel()
        await asyncio.sleep(0)
        self.vault.fail_writes = 0
        doc0 = copy.deepcopy(self.store.data)
        await a.close()
        docs = []
        self.after_fence()
        b, pushed = await self.restart_from(doc0, capture=docs)
        self.assertEqual(pushed, ["signed_out"])
        self.assertEqual((b.state(), b.acct.get("mfa_reason")), ("needs_mfa", "signed_out"))
        await b.close()
        for doc in docs:
            already = sum(1 for k in doc.get("sent", []) if k.startswith("signin:signed_out:"))
            r, again = await self.restart_from(doc)
            self.assertEqual(already + again.count("signed_out"), 1, "a restart here pushes once in total")
            await r.close()

    async def test_a_tap_lock_breaks_only_for_a_vault_rpc(self):
        # The breaker is for the row-lock cycle only: a holder busy on GE (not the vault) keeps the tap waiting
        # to its deadline, as before.
        a = await self.mfa_ready()
        ch = self.challenge(a).challenge
        await a.lock.acquire()
        t0 = time.monotonic()
        try:
            res = await a.accept(ch, "c1", time.monotonic() + si.TAP_VAULT_WAIT_S + 2, "mfa_send", None)
        finally:
            a.lock.release()
        self.assertEqual(res.outcome, "stale")
        self.assertGreater(time.monotonic() - t0, si.TAP_VAULT_WAIT_S)

    async def test_a_stale_poll_read_never_rolls_back_a_finish(self):
        # Review r10 item 1, the other interleaving: a poll reads save R1, a same-value save R2 lands, and the
        # finish (in its write backoff) must not move on before the poll applies what it read. Before, the
        # finish advanced to R2 and the poll then applied the stale R1 over it.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 1
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        for _ in range(50):
            if a.acct.get("last_error") == "save_pending":
                break
            await asyncio.sleep(0.05)
        self.assertEqual(a.acct.get("last_error"), "save_pending")
        r1 = self.vault.cred_rev
        real, gate, reading = self.vault.creds, threading.Event(), threading.Event()

        def creds():
            got = real()
            reading.set()
            gate.wait(10)
            return got
        self.vault.creds = creds
        poll = asyncio.ensure_future(a.poll())
        await asyncio.to_thread(reading.wait, 5)
        self.vault.save()                     # same values: R2
        await asyncio.sleep(2.6)              # the finish's 2 s backoff has run out
        gate.set()
        await poll
        self.vault.creds = real
        self.assertFalse(a.state() == "ok" and a.acct.get("cred_rev") == r1,
                         "a stale read rolled the finished account back to R1")
        await self.finished(a)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertEqual(a.acct.get("cred_rev"), self.vault.cred_rev)
        self.assertEqual(self.tokens, ["RT-SECRET-1"])

    async def test_repeated_credential_read_failures_still_leave_finishing(self):
        # Review r10 item 2: with no finish task, finishing is left even when the credentials can't be read;
        # the landed token waits until a read has checked them.
        a = await self.orphan_with_landed_write()
        self.vault.fail_reads = 3
        for _ in range(3):
            await a.poll()
            self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.assertEqual(self.tokens, [], "a token was used before the credentials were checked")
        self.assertIsNotNone(self.store.data["pending"], "the marker is held for a checked poll")
        await a.poll()
        self.assertEqual(a.state(), "ok")
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual(self.pushes, [])

    async def test_same_values_saved_during_the_write_backoff_keeps_the_token(self):
        # Review r10 item 3: the first write fails, and a same-value save is applied by a poll during the
        # backoff. The exchange already happened, so the finish makes its one fenced write against the new save.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 1
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        for _ in range(50):
            if a.acct.get("last_error") == "save_pending":
                break
            await asyncio.sleep(0.05)
        self.assertEqual(a.acct.get("last_error"), "save_pending")
        self.vault.save()
        await a.poll()
        self.assertEqual(a.acct.get("cred_rev"), self.vault.cred_rev)
        await self.finished(a)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        self.assertEqual(self.vault.writes[-1][2], self.vault.cred_rev)
        self.assertEqual(len(self.vault.writes), 2, "one failed write, then one against the new save")
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual(self.pushes, [])

    async def test_a_landed_write_survives_a_same_value_save_and_a_failed_re_read(self):
        # Review r12 item 1, the exact sequence: the first fenced write commits but its reply is lost; a
        # same-value save is applied during the backoff; the finish's credential re-read fails once. The finish
        # used to clear the marker, and the account stayed at needs_mfa with the token saved in the vault.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        real, calls = self.vault.write, []

        def write(*args):
            calls.append(args)
            res = real(*args)
            if len(calls) == 1:
                raise OSError("reply lost")   # landed
            return res
        self.vault.write = write
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        for _ in range(50):
            if a.acct.get("last_error") == "save_pending":
                break
            await asyncio.sleep(0.05)
        self.assertEqual(a.acct.get("last_error"), "save_pending")
        self.vault.save()                    # same values, new cred_rev
        await a.poll()                       # applied during the backoff
        self.vault.fail_reads = 1            # the finish's re-read of the credentials fails
        a._spawn = lambda coro: coro.close()   # (the poll it spawns is run by hand below)
        await self.finished(a)
        del a._spawn
        self.assertEqual(len(calls), 1, "no second write: the re-read failed")
        self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.assertIsNotNone(self.store.data["pending"], "a write may have landed: the marker stays")
        self.assertEqual(self.tokens, [])
        st = a.account_state(self.vault.cred_rev)
        self.assertFalse(st.challenge, "no challenge while recovery is owed")
        # The vault is readable again: recovery finds the landed token.
        pw, n = self.pw_posts(), self.ge_requests()
        await a.poll()
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertEqual(self.tokens, ["RT-SECRET-1"])
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual((self.pushes, self.pw_posts(), self.ge_requests()), ([], pw, n))

    async def test_a_later_refusal_settles_only_its_own_write(self):
        # Review r12 item 1: the first write landed (reply lost); after a same-value save the one write against
        # it is refused (another save landed first). The refusal says nothing about the first write: the marker
        # stays, and a restart before any poll recovers the token from the vault.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        real, calls = self.vault.write, []

        def write(*args):
            calls.append(args)
            if len(calls) == 2:
                self.vault.save()            # yet another same-value save: this write is refused
            res = real(*args)
            if len(calls) == 1:
                raise OSError("reply lost")
            return res
        self.vault.write = write
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        for _ in range(50):
            if a.acct.get("last_error") == "save_pending":
                break
            await asyncio.sleep(0.05)
        self.vault.save()
        await a.poll()
        a._spawn = lambda coro: coro.close()
        await self.finished(a)
        self.assertEqual(len(calls), 2)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.assertIsNotNone(self.store.data["pending"], "the refusal settled only the second write")
        await a.close()
        n = self.ge_requests()
        b = self.account()
        await b.start()
        self.assertEqual((b.state(), b.acct.get("last_error")), ("ok", ""))
        self.assertEqual(b.token, "RT-SECRET-1")
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual((self.pushes, self.ge_requests()), ([], n))

    async def test_a_refusal_with_no_write_in_transit_clears_the_marker(self):
        # The other side of r12: every write of the finish was answered (a refusal), so nothing could have
        # landed and the marker goes with the outcome in one commit; nothing is owed.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.save()
        real, calls = self.vault.write, []

        def write(*args):
            calls.append(args)
            if len(calls) == 2:
                self.vault.save()
            return real(*args)
        self.vault.write = write
        docs = self.capture_writes()
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        a._spawn = lambda coro: coro.close()
        await self.finished(a)
        self.assertEqual(len(calls), 2)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("needs_mfa", "finish_failed"))
        self.assertIsNone(self.store.data["pending"])
        marked = False
        for d in docs:
            if d["pending"]:
                marked = True
            self.assertFalse(marked and d["pending"] is None and d["account"].get("state") == "finishing",
                             "the marker went in the outcome's own write")
        self.assertTrue(marked)

    async def test_pending_marker_reconciles_on_restart(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 99  # the hub never confirms the write
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await asyncio.sleep(0.2)
        self.assertEqual(a.state(), "finishing")
        marker = self.store.data["pending"]
        self.assertEqual((marker["rev"], marker["cred_rev"]), (1, "c1"))
        a.finish_task.cancel()
        # The write did land after all (the reply was lost): a restart finds it and resumes, no GE request.
        self.vault.fail_writes = 0
        self.vault.data[marker["name"]] = json.dumps({"cred_mac": a.cred_mac, "refresh_token": "RT-SECRET-1",
                                                      "saved_at": 1})
        self.vault.revs[marker["name"]] = 1
        n = self.ge_requests()
        b = self.account()
        await b.start()
        self.assertEqual(b.state(), "ok")
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual(self.ge_requests(), n)
        self.assertEqual(self.pushes, [])

    async def test_a_marker_whose_write_landed_waits_for_a_newer_write_in_its_fence(self):
        # Review r14 item 1 at the marker: the marked write (rev 1) landed, but a newer token write (rev 2, e.g.
        # a rotation run while the save was lost) was sent and is unresolved when the process dies. Recovery
        # doesn't activate rev 1 inside the fence; it resumes on rev 2 once it lands, with no GE request.
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 99
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await asyncio.sleep(0.2)
        marker = self.store.data["pending"]
        a.finish_task.cancel()
        a._set(write_fence_rev=2)                     # the newer write, sent inside the fence (white-box)
        self.vault.fail_writes = 0
        self.vault.data[marker["name"]] = json.dumps({"cred_mac": a.cred_mac, "refresh_token": "RT-SECRET-1",
                                                      "saved_at": 1})
        self.vault.revs[marker["name"]] = 1
        n, ntok = self.ge_requests(), len(self.tokens)
        b = self.account()
        await b.start()
        self.assertNotEqual(b.state(), "ok", "rev 1 isn't final while rev 2 may land")
        self.assertIsNone(b.token)
        self.assertEqual(len(self.tokens), ntok)
        self.vault.data[marker["name"]] = json.dumps({"cred_mac": a.cred_mac, "refresh_token": "RT-SECRET-2",
                                                      "saved_at": 2})
        self.vault.revs[marker["name"]] = 2
        await b.poll()
        self.assertEqual((b.state(), b.token), ("ok", "RT-SECRET-2"))
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual(self.ge_requests(), n)
        self.assertEqual(self.pushes, [])

    async def test_pending_marker_without_the_write_is_signed_out_once(self):
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 99
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await asyncio.sleep(0.2)
        a.finish_task.cancel()
        self.vault.fail_writes = 0
        n = self.ge_requests()
        self.after_fence()
        b = self.account()
        await b.start()
        self.assertEqual((b.state(), b.acct.get("mfa_reason")), ("needs_mfa", "signed_out"))
        self.assertEqual(len([p for p in self.pushes if p[0] == "signed_out"]), 1)
        self.assertEqual(self.ge_requests(), n)

    async def test_a_save_that_misses_its_deadline_stays_signed_in_with_no_push(self):
        # Review r3 item 2: GE's session works, only the save fails: signed in on it (save_pending, then
        # save_failed after 10 min), no signed_out push; the write landing later clears the marker.
        old, old_r = si.SAVE_S, si.ROTATE_RETRY_S
        si.SAVE_S, si.ROTATE_RETRY_S = 0.3, 0.05
        self.addCleanup(setattr, si, "SAVE_S", old)
        self.addCleanup(setattr, si, "ROTATE_RETRY_S", old_r)
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 10 ** 6
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        for _ in range(100):
            if a.state() == "ok":
                break
            await asyncio.sleep(0.05)
        st = a.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", "save_pending"))
        self.assertEqual(self.tokens, ["RT-SECRET-1"], "alerts run on the session in memory")
        self.assertIsNotNone(self.store.data["pending"], "a restart can still reconcile")
        a.unsaved_since -= si.UNSAVED_ERROR_S
        self.assertEqual(a.account_state("c1").last_error, "save_failed")
        self.assertEqual(self.pushes, [])
        self.assertIsNotNone(a.retry_task, "the background writer keeps trying")
        self.vault.fail_writes = 0
        await asyncio.wait_for(a.retry_task, 5)
        self.assertIsNone(a.unsaved)
        self.assertEqual(a.state(), "ok")
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual(a.account_state("c1").last_error, "")
        self.assertEqual(self.pushes, [])

    async def first_lost(self, give_up_s=3600):
        """A first sign-in whose save missed its deadline, then whose access token ran out: save_lost with the
        pending marker still on record."""
        for name, value in (("SAVE_S", 0.3), ("ROTATE_RETRY_S", 0.05), ("SAVE_LOST_GIVE_UP_S", give_up_s)):
            self.addCleanup(setattr, si, name, getattr(si, name))
            setattr(si, name, value)
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 10 ** 6
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        for _ in range(100):
            if a.state() == "ok":
                break
            await asyncio.sleep(0.05)
        self.assertEqual(a.unsaved, "RT-SECRET-1")
        self.assertEqual(a.refresh_gate(False), "blocked")
        for _ in range(100):
            if a.save_lost() and self.pushes:
                break
            await asyncio.sleep(0.02)
        self.assertTrue(a.save_lost())
        self.assertIsNotNone(self.store.data["pending"])
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])
        return a

    async def test_a_restart_after_a_first_sign_in_save_committed_resumes_ok(self):
        # Review r5 item 1: the writer commits and clears the marker before recovery flips save_lost to ok.
        a = await self.first_lost()

        async def not_yet():
            return None
        a._resume_saved = not_yet
        self.vault.fail_writes = 0
        for _ in range(100):
            if self.store.data["pending"] is None:
                break
            await asyncio.sleep(0.02)
        self.assertIsNone(self.store.data["pending"], "committed and cleared")
        self.assertTrue(a.save_lost())
        await a.close()
        n = self.ge_requests()
        b = self.account()
        await b.start()
        st = b.account_state("c1")
        self.assertEqual((st.state, st.last_error), ("ok", ""))
        self.assertEqual(b.token, "RT-SECRET-1")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])
        self.assertEqual(self.ge_requests(), n)

    async def test_a_restart_after_a_first_sign_in_give_up_pushes_nothing_more(self):
        # Review r5 item 2, r13 item 2: the give-up commits its signed_out outcome with the marker (kept, the
        # writes may still land inside the write fence, and marked as pushed) in one commit, so a restart that
        # then finds the write absent clears the marker and pushes nothing again.
        a = await self.first_lost(give_up_s=0.2)
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        occ = a.acct.get("occurrence_id")
        self.assertEqual(self.store.data["pending"]["signed_out"], occ)
        await a.close()
        n = self.ge_requests()
        self.after_fence()
        b = self.account()
        await b.start()
        st = b.account_state("c1")
        self.assertEqual((st.state, st.mfa_reason, st.last_error), ("needs_mfa", "signed_out", ""))
        self.assertTrue(st.challenge)
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual(b.acct.get("occurrence_id"), occ, "the same occurrence")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertEqual(self.ge_requests(), n)

    def land_marked_token(self):
        """The tapped sign-in's write landed after all (its reply lost): the vault holds the marked token."""
        marker = self.store.data["pending"]
        self.vault.data[marker["name"]] = json.dumps({"cred_mac": self.cred_mac_of_store(), "refresh_token":
                                                      "RT-SECRET-1", "saved_at": 1})
        self.vault.revs[marker["name"]] = marker["rev"]

    def cred_mac_of_store(self):
        return self.store.data["account"]["cred_mac"]

    async def test_the_writer_asks_the_vault_before_giving_up_a_marked_save(self):
        # Review r12: a write under the marker failed in transit, so before the writer gives up it reads the
        # vault: the token is there, so ok, no signed_out push.
        a = await self.first_lost(give_up_s=0.3)
        self.land_marked_token()
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertEqual(a.token, "RT-SECRET-1")
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"])

    async def test_a_give_up_the_vault_cant_check_keeps_the_marker(self):
        # Review r12: the vault can't be read when the writer gives up: signed out (its push), the marker kept;
        # once the vault is readable, recovery finds the landed token. No further push.
        a = await self.first_lost(give_up_s=0.3)
        self.land_marked_token()
        self.vault.fail_records = 10 ** 6
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual((a.state(), a.acct.get("mfa_reason")), ("needs_mfa", "signed_out"))
        self.assertIsNotNone(self.store.data["pending"], "the vault couldn't say: the marker stays")
        self.assertFalse(a.account_state("c1").challenge, "no challenge while recovery is owed")
        self.vault.fail_records = 0
        n = self.ge_requests()
        await a.poll()
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertEqual(self.ge_requests(), n)

    # -- the write fence (review r13 item 1) and the give-up's one push (r13 item 2) ----------------------------
    async def marked_finish_cut_off(self):
        """A tapped sign-in whose fenced writes all failed in transit (any may still commit), its process gone."""
        a = await self.mfa_ready()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 99
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        await asyncio.sleep(0.2)
        a.finish_task.cancel()
        await asyncio.sleep(0)
        self.vault.fail_writes = 0
        self.assertGreater(self.store.data["account"]["write_fence"], self.wall(), "the fence is on disk")
        await a.close()

    async def test_recovery_inside_the_write_fence_waits_for_a_late_write(self):
        # The reviewer's sequence: recovery reads "absent", then the write that was still on its way commits.
        # Inside the fence the read can't settle the marker: no signed_out, no challenge; the late write is
        # found at the next poll and the account resumes, with no push and no GE request.
        await self.marked_finish_cut_off()
        n = self.ge_requests()
        b = self.account()
        await b.start()                                  # reads the vault: nothing there yet
        self.assertIsNotNone(self.store.data["pending"], "an absent read inside the fence settles nothing")
        self.assertEqual(self.pushes, [])
        self.assertFalse(b.account_state(self.vault.cred_rev).challenge, "no challenge while recovery is owed")
        self.land_marked_token()                         # the late write commits after that read
        await b.poll()
        self.assertEqual((b.state(), b.acct.get("last_error")), ("ok", ""))
        self.assertEqual(b.token, "RT-SECRET-1")
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual((self.pushes, self.ge_requests()), ([], n))

    async def test_recovery_after_the_write_fence_trusts_an_absent_read(self):
        # The other side: once the fence has passed, no write can still commit, so an absent read signs out
        # (one push for the restart that lost the session).
        await self.marked_finish_cut_off()
        b = self.account()
        await b.start()
        self.assertEqual(self.pushes, [])
        self.after_fence()
        await b.poll()
        self.assertEqual((b.state(), b.acct.get("mfa_reason")), ("needs_mfa", "signed_out"))
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual([p[0] for p in self.pushes], ["signed_out"])
        self.assertTrue(b.account_state(self.vault.cred_rev).challenge)

    async def test_a_give_up_inside_the_write_fence_keeps_the_marker_for_a_late_write(self):
        # The writer gives up right after its own writes (inside their fence) with the vault readable and the
        # token not there yet: signed out (its one push), the marker kept. The late write then commits and the
        # next poll resumes on it, with no further push.
        a = await self.first_lost(give_up_s=0.3)
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual((a.state(), a.acct.get("mfa_reason")), ("needs_mfa", "signed_out"))
        self.assertIsNotNone(self.store.data["pending"], "an absent read inside the fence keeps the marker")
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.land_marked_token()
        n = self.ge_requests()
        await a.poll()
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertEqual(a.token, "RT-SECRET-1")
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertEqual(self.ge_requests(), n)

    async def test_a_give_up_after_the_write_fence_clears_the_marker(self):
        # The writer's last write is past its fence when it gives up: an absent read is trusted, the marker goes
        # with the signed_out outcome in one commit.
        a = await self.first_lost()
        self.after_fence()
        si.SAVE_LOST_GIVE_UP_S = 0                       # (first_lost restores it)
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual((a.state(), a.acct.get("mfa_reason")), ("needs_mfa", "signed_out"))
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertTrue(a.account_state("c1").challenge)

    async def give_up_kept_marker(self, crash_before_outbox=False):
        a = await self.first_lost(give_up_s=0.2)
        self.crash_before_outbox = crash_before_outbox
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertIsNotNone(self.store.data["pending"], "kept: the writes may still land")
        occ = self.store.data["account"]["occurrence_id"]
        await a.close()
        return occ

    async def test_a_kept_marker_found_absent_after_a_restart_pushes_nothing_more(self):
        # Review r13 item 2: the give-up's signed_out went out (the outbox took it); a restart then finds the kept
        # marker's write absent. The marker goes; the restart is not a second signed_out.
        occ = await self.give_up_kept_marker()
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.after_fence()
        for _ in range(2):
            b = self.account()
            await b.start()
            st = b.account_state("c1")
            self.assertEqual((st.state, st.mfa_reason, st.last_error), ("needs_mfa", "signed_out", ""))
            self.assertTrue(st.challenge)
            await b.close()
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertEqual(self.pushes[-1][1], occ)

    async def test_a_kept_marker_found_absent_before_the_outbox_took_the_push_pushes_once(self):
        # Review r13 item 2: the process died after the give-up's commit but before the outbox took its intent. The
        # restart replays that intent (one push) and, finding the write absent, clears the marker without another.
        occ = await self.give_up_kept_marker(crash_before_outbox=True)
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"], "the process died before the outbox write")
        self.assertEqual(self.store.data["account"]["push"]["reason"], "signed_out")
        self.crash_before_outbox = False
        self.after_fence()
        for _ in range(2):
            b = self.account()
            await b.start()
            self.assertEqual((b.state(), b.acct.get("mfa_reason")), ("needs_mfa", "signed_out"))
            await b.close()
        self.assertIsNone(self.store.data["pending"])
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertEqual(self.pushes[-1][1], occ, "the give-up's own occurrence")
        self.assertIsNone(self.store.data["account"].get("push"))

    async def test_a_restart_inside_the_write_fence_makes_no_password_sign_in(self):
        # Review r13, the other vault-read trust point: an automatic sign-in's write failed in transit and the
        # process died. A restart that reads no token inside the fence must not start a password sign-in (the
        # write may still land); once it does, the next poll resumes on it.
        self.fake.mfa = False
        self.vault.fail_writes = 99
        a = self.account()
        await a.start()
        name, mac = a.record_name, a.cred_mac
        self.assertIsNone(self.vault.data.get(name))
        await a.close()
        self.vault.fail_writes = 0
        self.forget_passwords()
        pw = self.pw_posts()
        b = self.account()
        await b.start()
        self.assertEqual(self.pw_posts(), pw, "no password sign-in while a write may still land")
        self.vault.data[name] = json.dumps({"cred_mac": mac, "refresh_token": "RT-SECRET-1", "saved_at": 1})
        self.vault.revs[name] = 1
        await b.poll()
        self.assertEqual(b.state(), "ok")
        self.assertEqual(b.token, "RT-SECRET-1")
        self.assertEqual(self.pw_posts(), pw)

    async def test_first_sign_in_recovery_has_no_durable_half_state(self):
        # Review r6 item 1: recovery clears lost_rev and sets ok in one write, so a restart at any of its
        # writes resumes ok, never signs out.
        a = await self.first_lost()
        docs = self.capture_writes()
        self.vault.fail_writes = 0
        for _ in range(100):
            if a.state() == "ok" and not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual((a.state(), a.acct.get("last_error")), ("ok", ""))
        self.assertTrue(docs)
        for doc in docs:
            acct = doc["account"]
            self.assertFalse(acct.get("last_error") == si.SAVE_LOST_ERROR and acct.get("lost_rev") is None,
                             "save_lost on disk without its lost_rev")
            b, pushed = await self.restart_from(doc)
            self.assertEqual(b.state(), "ok", "a restart at this write resumes ok")
            self.assertEqual(pushed, [], "and pushes nothing")
            await b.close()

    async def test_a_give_up_with_a_restart_before_the_outbox_write_pushes_once(self):
        # Review r6 item 2: the signed_out push intent is committed with the give-up; a restart before the
        # outbox takes it replays it once, and a second restart sends nothing more.
        a = await self.first_lost(give_up_s=0.2)
        self.crash_before_outbox = True
        for _ in range(100):
            if not a.save_lost():
                break
            await asyncio.sleep(0.02)
        self.assertEqual([p[0] for p in self.pushes], ["save_lost"], "the process died before the outbox write")
        self.assertEqual(self.store.data["account"]["push"]["reason"], "signed_out")
        occ = a.acct.get("occurrence_id")
        await a.close()
        self.crash_before_outbox = False
        for _ in range(2):
            b = self.account()
            await b.start()
            self.assertEqual(b.state(), "needs_mfa")
            await b.close()
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertEqual(self.pushes[-1][1], occ, "the give-up's own occurrence")
        self.assertIsNone(self.store.data["account"].get("push"))

    async def test_a_restart_in_first_sign_in_save_lost_signs_out_once(self):
        a = await self.first_lost()
        await a.close()
        self.after_fence()
        b = self.account()
        await b.start()
        self.assertEqual((b.state(), b.acct.get("last_error")), ("needs_mfa", ""))
        self.assertEqual([p[0] for p in self.pushes], ["save_lost", "signed_out"])
        self.assertIsNone(self.store.data["pending"])

    async def test_revoked_token_runs_one_gated_password_sign_in(self):
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.forget_passwords()
        self.fake.mfa = True
        await a.revoked()
        self.assertEqual((a.state(), a.acct.get("mfa_reason")), ("needs_mfa", "signed_out"))
        self.assertEqual(self.account_paths(), [])
        self.assertEqual(len([p for p in self.pushes if p[0] == "signed_out"]), 1)
        self.assertEqual(a.acct.get("dead_rev"), 1)


if __name__ == "__main__":
    unittest.main()


class CredsTests(Base):
    """Review item 5: one Settings save's email and password, and a retry without an edit or restart."""

    def signins(self):
        return [b for p, b in self.fake.bodies if p.startswith("/oauth2/g_authenticate")]

    async def test_a_save_between_the_reads_never_pairs_two_saves(self):
        hits = []

        def save_once(v):
            if not hits:
                hits.append(1)
                v.save(email="second.save@example.com", password="second-save-pw")
        self.vault.between_reads = save_once
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "ok")
        (body,) = self.signins()
        self.assertEqual(body.get("username"), "second.save@example.com")
        self.assertEqual(body.get("password"), "second-save-pw", "the password from the same save as the email")
        self.assertEqual(a.acct.get("cred_rev"), "c2")

    async def test_credentials_that_keep_moving_wait_for_the_next_poll(self):
        self.vault.between_reads = lambda v: v.save(password="moving-" + str(getattr(v, "saves", 0)))
        a = self.account()
        await a.start()
        self.assertFalse(a.started)
        self.assertEqual(self.ge_requests(), 0, "no request with a mismatched pair")
        self.vault.between_reads = None
        self.fake.mfa = False
        await a.poll()
        self.assertTrue(a.started)
        self.assertEqual(a.state(), "ok")
        self.assertEqual(len(self.signins()), 1)

    async def test_a_failed_first_read_is_retried_by_poll(self):
        self.vault.fail_reads = 1
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.assertEqual(self.ge_requests(), 0)
        await a.poll()
        self.assertEqual(a.state(), "ok")

    async def test_a_busy_first_sign_in_recovers_without_an_edit_or_restart(self):
        self.fake.auth = "429"
        a = self.account()
        await a.start()
        self.assertEqual(len(self.signins()), 1)
        self.assertTrue(a._hold("busy"))
        await a.poll()
        self.assertEqual(len(self.signins()), 1, "not before the hold and the password gap pass")
        self.fake.auth, self.fake.mfa = "ok", False
        self.store.commit(lambda d: d["holds"].pop("busy", None))
        await a.poll()
        self.assertEqual(len(self.signins()), 1, "the 10-minute password gap still applies")
        self.forget_passwords()
        await a.poll()
        self.assertEqual(len(self.signins()), 2)
        self.assertEqual(a.state(), "ok")
        await a.poll()
        self.assertEqual(len(self.signins()), 2, "no retry once signed in")

    # -- review round 2, item 5: recovery paths that resume under the budgets ---------------------------
    async def test_a_failed_session_record_read_at_start_is_read_again_by_poll(self):
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "ok")
        n, pw = self.ge_requests(), len(self.signins())
        self.vault.fail_records = 1
        b = self.account()
        await b.start()
        self.assertIsNone(b.token)
        self.assertEqual(self.ge_requests(), n, "no password sign-in for a read that failed")
        await b.poll()
        self.assertEqual(b.state(), "ok")
        self.assertTrue(b.token)
        self.assertEqual((self.ge_requests(), len(self.signins())), (n, pw))

    async def test_a_password_sign_in_deferred_by_the_budget_runs_when_it_allows(self):
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.assertEqual(len(self.signins()), 1)
        await a.revoked()                         # GE refused the token inside the 10-minute password gap
        self.assertEqual(len(self.signins()), 1, "deferred by the password budget")
        self.assertNotEqual(a.state(), "ok")
        await a.poll()
        self.assertEqual(len(self.signins()), 1, "still inside the gap")
        self.forget_passwords()
        await a.poll()
        self.assertEqual(len(self.signins()), 2, "the gap has passed: one sign-in, no edit or restart")
        self.assertEqual(a.state(), "ok")
        await a.poll()
        self.assertEqual(len(self.signins()), 2)

    async def test_a_token_save_that_failed_after_an_automatic_sign_in_is_written_again(self):
        self.fake.mfa = False
        self.vault.fail_writes = 1
        a = self.account()
        await a.start()
        self.assertNotEqual(a.state(), "ok")
        self.assertEqual(self.vault.data, {})
        n = self.ge_requests()
        await a.poll()
        self.assertEqual(a.state(), "ok")
        self.assertEqual(len(self.vault.data), 1)
        self.assertEqual(self.ge_requests(), n, "the same token, written again: no GE request")
        self.assertEqual(len(self.signins()), 1)
        self.assertEqual(self.tokens, ["RT-SECRET-1"])

    async def test_a_transient_failure_backs_off_then_retries_once(self):
        self.fake.callback = "error"      # GE redirects with an error: refused, backed off (§1.7.2)
        self.fake.mfa = False
        a = self.account()
        await a.start()
        self.assertEqual(a.state(), "refused")
        backoff = a._hold("backoff")
        self.assertTrue(backoff)
        self.forget_passwords()
        await a.poll()
        self.assertEqual(len(self.signins()), 1, "the backoff holds")
        self.fake.callback = "recorded"
        self.store.commit(lambda d: d["holds"].pop("backoff", None))
        await a.poll()
        self.assertEqual(len(self.signins()), 2)
        self.assertEqual(a.state(), "ok")