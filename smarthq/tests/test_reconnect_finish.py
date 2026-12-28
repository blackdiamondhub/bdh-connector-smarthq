"""A reconnect never loses a finish (#11). Every proactive token refresh rotates the websocket (about once
an hour), and drops and recycles do too. A finish at any point around one must send exactly one alert:
before the close, during the gap, buffered before the first snapshot, or in the first minute after. A
reconnect with no finish, a stop in the gap, or a run that never armed sends none. Driven through the
worker's queue entries, as the client produces them."""
import asyncio
import os
import tempfile
import unittest

from websockets.protocol import State

from smarthq.connector import client as cl
from smarthq.connector import decode as d
from smarthq.connector import engine as _engine
from smarthq.connector.store import Store
from smarthq.connector.worker import Worker
from smarthq.tests import fakege as fg
from smarthq.tests.test_engine import Clock, item, snap
from smarthq.tests.test_worker import FakeAp

ARM_S = _engine.ARM_S
HOLD_S = getattr(_engine, "HOLD_S", 120.0)   # not imported by name, so these tests also run (and fail) on b3

MAC, SER, ACCT = "D828C9000001", "SA000001N", "a" * 64
WHYS = ("refresh", "drop", "recycle")


def t_iso(sec):
    """GE's delta time for ``sec`` seconds after 21:00:00 (the snapshot fixtures' time)."""
    return "2026-12-21T21:%02d:%02d.000Z" % divmod(int(sec), 60)


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.workers = []

    async def asyncTearDown(self):
        for w in self.workers:
            w.io.shutdown(wait=False)

    async def make(self):
        self.clock = Clock()
        self.tmp = tempfile.mkdtemp()
        self.ap = FakeAp()
        w = Worker(store=Store(os.path.join(self.tmp, "smarthq.json")), vault=fg.FakeVault(), appliances=self.ap,
                   mono=self.clock, wall=lambda: 1_766_000_000 + self.clock.t)
        w.loop, w.queue = asyncio.get_running_loop(), asyncio.Queue()
        self.workers.append(w)
        w.account.cred_mac = ACCT
        self.done = []

        async def act(actions):
            self.done += [a for a in actions if a[0] == "finish"]
        w.act = act
        self.ap.bind(SER)
        await w._refresh_bindings()
        self.w, self.conn = w, 1
        await w.handle(("conn", 1, ACCT))
        await w.handle(("list", 1, [item(MAC, "BDL Left")]))
        await w.handle(("snapshot", 1, MAC, snap("00", serial=SER)))
        return w

    async def at(self, t):
        while self.clock.t + 5 < t:
            self.clock.t += 5
            await self.w._tick()
        self.clock.t = t
        await self.w._tick()

    async def delta(self, value, t, conn=None):
        await self.at(t)
        await self.w.handle(("delta", conn or self.conn, MAC, d.STATE, value, t_iso(t)))

    async def armed_run(self, start=10, until=200):
        await self.delta("02", start)
        await self.at(until)
        self.assertTrue(self.w.engine.candidates[SER].armed)

    async def close(self, why, t):
        await self.at(t)
        await self.w.handle(("gap", self.conn, why))

    async def reopen(self, t, state=None, snap_time="12/21/2026 21:00:00"):
        """The next connection: conn, list, and (unless ``state`` is None) the machine's snapshot."""
        self.clock.t = t
        self.conn += 1
        await self.w.handle(("conn", self.conn, ACCT))
        await self.w.handle(("list", self.conn, [item(MAC, "BDL Left")]))
        if state is not None:
            await self.snapshot(state, t, snap_time)

    async def snapshot(self, state, t, snap_time="12/21/2026 21:00:00"):
        self.clock.t = t
        await self.w.handle(("snapshot", self.conn, MAC, snap(state, serial=SER, time_=snap_time)))


class FinishAroundAReconnect(Base):
    async def test_finish_just_before_the_close(self):
        for why in WHYS:
            with self.subTest(why=why):
                await self.make()
                await self.armed_run()
                await self.delta("04", 300)
                await self.close(why, 300.5)
                await self.reopen(301, "04")
                await self.delta("04", 302)          # a redelivered Finished: still one
                await self.at(600)
                self.assertEqual(len(self.done), 1, self.done)

    async def test_finish_during_the_gap(self):
        for why in WHYS:
            with self.subTest(why=why):
                await self.make()
                await self.armed_run()
                await self.close(why, 300)
                await self.reopen(301.5, "04", snap_time="12/21/2026 21:05:01")
                self.assertEqual(len(self.done), 1, "the run ended in the gap: one alert")
                self.assertEqual(self.done[0][1]["serial"], SER)
                self.assertIsNotNone(self.done[0][1]["started_at"], "the live start carries across the gap")
                await self.delta("04", 302)
                await self.delta("00", 600)
                self.assertEqual(len(self.done), 1, "no duplicate")

    async def test_finish_buffered_before_the_first_snapshot(self):
        for why in WHYS:
            with self.subTest(why=why):
                await self.make()
                await self.armed_run()
                await self.close(why, 300)
                await self.reopen(301)
                await self.delta("04", 301.5)        # arrives before the snapshot it is newer than
                await self.snapshot("02", 302)
                self.assertEqual(len(self.done), 1, self.done)
                await self.at(600)
                self.assertEqual(len(self.done), 1)

    async def test_finish_in_the_first_minute_after(self):
        # 16.4 s is the Sun Peaks miss (21:05:38 refresh, 21:05:55 finish).
        for why in WHYS:
            for after in (0.5, 16.4, 30, ARM_S - 1, ARM_S + 5):
                with self.subTest(why=why, after=after):
                    await self.make()
                    await self.armed_run()
                    await self.close(why, 300)
                    await self.reopen(300.6, "02")
                    await self.delta("04", 300.6 + after)
                    await self.at(900)
                    self.assertEqual(len(self.done), 1, self.done)

    async def test_two_refreshes_then_a_finish(self):
        await self.make()
        await self.armed_run()
        await self.close("refresh", 300)
        await self.reopen(301, "02")
        await self.close("refresh", 320)
        await self.reopen(321, "02")
        await self.delta("04", 330)
        self.assertEqual(len(self.done), 1)


class NoFinishNoAlert(Base):
    async def test_reconnect_with_no_finish(self):
        for why in WHYS:
            with self.subTest(why=why):
                await self.make()
                await self.armed_run()
                await self.close(why, 300)
                await self.reopen(301, "02")
                await self.at(1200)
                self.assertEqual(self.done, [])
                await self.delta("04", 1300)           # the same run ends live later: one
                self.assertEqual(len(self.done), 1)

    async def test_stopped_in_the_gap(self):
        for why in WHYS:
            with self.subTest(why=why):
                await self.make()
                await self.armed_run()
                await self.close(why, 300)
                await self.reopen(301, "00")
                await self.delta("02", 320)
                await self.delta("04", 340)           # a new 20 s run: never armed
                self.assertEqual(self.done, [])

    async def test_a_run_that_never_armed(self):
        for why in WHYS:
            with self.subTest(why=why):
                await self.make()
                await self.delta("02", 10)
                await self.close(why, 40)              # 30 s running
                await self.reopen(100, "02")           # the 60 s in the gap don't count
                await self.delta("04", 120)            # 50 s observed running
                self.assertEqual(self.done, [])
                await self.make()
                await self.delta("02", 10)
                await self.close(why, 40)
                await self.reopen(100, "04")           # finished in the gap, never armed
                self.assertEqual(self.done, [])

    async def test_a_long_gap_still_fails_closed(self):
        for snap_late in (True, False):
            with self.subTest(snap_late=snap_late):
                await self.make()
                await self.armed_run()
                await self.close("drop", 300)
                if snap_late:
                    await self.reopen(300 + HOLD_S + 1, "04")      # the snapshot comes too late
                else:
                    await self.at(300 + HOLD_S + 5)                # the hold runs out first
                    await self.reopen(300 + HOLD_S + 6, "04")
                self.assertEqual(self.done, [])
                self.assertEqual(self.w.engine.missed, 1)

    async def test_a_client_stop_clears(self):
        # New credentials or a new token stop the client (worker._stop_client): no continuity is assumed.
        await self.make()
        await self.armed_run()
        self.w.engine.gap()
        await self.reopen(301, "02")
        await self.delta("04", 320)
        self.assertEqual(self.done, [])


class GapEvidenceInOrder(Base):
    """What the first snapshot after a gap, and the deltas buffered before it, may prove. They are taken in
    GE's time order: a stop or a new run seen in the gap ends the held run with no alert, and a finish only
    counts when GE timed it after everything already seen for the run. When the order can't be told, no
    alert (receipt time is not proof)."""

    async def buffered(self, value, t, erd=d.STATE):
        self.clock.t = t
        await self.w.handle(("delta", self.conn, MAC, erd, value, t_iso(t)))

    async def test_buffered_off_then_running_is_a_new_run(self):
        # The reviewer's sequence: off → running buffered, the snapshot says running, a short run then ends.
        for snap_time in ("12/21/2026 21:00:00", "12/21/2026 21:05:02"):
            with self.subTest(snap_time=snap_time):
                await self.make()
                await self.armed_run()
                await self.close("refresh", 300)
                await self.reopen(300.5)
                await self.buffered("00", 301)
                await self.buffered("02", 302)
                await self.snapshot("02", 302.5, snap_time)
                await self.delta("04", 330)           # 28 s: never armed
                await self.at(600)
                self.assertEqual(self.done, [])

    async def test_off_in_the_snapshot_then_running_buffered_after_it(self):
        await self.make()
        await self.armed_run()
        await self.close("refresh", 300)
        await self.reopen(300.5)
        await self.buffered("02", 303)
        await self.snapshot("00", 303.5, "12/21/2026 21:05:01")
        await self.delta("04", 330)
        self.assertEqual(self.done, [])

    async def test_pause_and_resume_in_the_gap_keep_the_run(self):
        await self.make()
        await self.armed_run()
        await self.close("refresh", 300)
        await self.reopen(300.5)
        await self.buffered("03", 301)
        await self.buffered("02", 305)
        await self.snapshot("02", 306, "12/21/2026 21:05:05")
        await self.delta("04", 330)
        self.assertEqual(len(self.done), 1, self.done)

    async def test_a_new_cycle_in_the_gap_is_a_new_run(self):
        await self.make()
        await self.delta("02", 10)
        await self.w.handle(("delta", self.conn, MAC, d.CYCLE, "01", t_iso(10)))
        await self.at(200)
        await self.close("refresh", 300)
        await self.reopen(300.5)
        await self.w.handle(("snapshot", self.conn, MAC,
                             snap("02", serial=SER) + [{"erd": d.CYCLE, "value": "02",
                                                        "time": "12/21/2026 21:05:00"}]))
        await self.delta("04", 330)
        self.assertEqual(self.done, [])

    async def test_a_finish_older_than_the_run_is_not_its_finish(self):
        await self.make()
        await self.armed_run(start=10)                       # GE started it at 21:00:10
        await self.close("refresh", 300)
        await self.reopen(301, "04", snap_time="12/21/2026 21:00:05")
        self.assertEqual(self.done, [])

    async def test_a_finish_older_than_newer_vendor_state_is_not_its_finish(self):
        for erd, values in ((d.REMAINING, ("003C",)), (d.STATE, ("03", "02"))):
            with self.subTest(erd=erd):
                await self.make()
                await self.armed_run(start=10, until=200)
                for i, v in enumerate(values):              # GE tells us about the run at 21:04:10+
                    await self.at(250 + i)
                    await self.w.handle(("delta", self.conn, MAC, erd, v, t_iso(250 + i)))
                await self.close("refresh", 300)
                await self.reopen(301, "04", snap_time="12/21/2026 21:04:05")
                self.assertEqual(self.done, [])

    async def test_no_time_no_alert(self):
        for bad in ("", "not a time"):
            with self.subTest(bad=bad):
                await self.make()
                await self.armed_run()
                await self.close("refresh", 300)
                await self.reopen(301, "04", snap_time=bad)
                self.assertEqual(self.done, [])

    async def test_a_buffered_finish_with_no_time_is_not_proof(self):
        await self.make()
        await self.armed_run()
        await self.close("refresh", 300)
        await self.reopen(300.5)
        self.clock.t = 301
        await self.w.handle(("delta", self.conn, MAC, d.STATE, "04", None))
        await self.snapshot("02", 302)
        self.assertEqual(self.done, [])

    async def test_finish_and_off_at_the_same_time_cannot_be_ordered(self):
        # GE times are whole seconds: a buffered Finished and a snapshot Off in the same second.
        for snap_state in ("00", "02"):
            with self.subTest(snap_state=snap_state):
                await self.make()
                await self.armed_run()
                await self.close("refresh", 300)
                await self.reopen(300.5)
                await self.buffered("04", 301)
                await self.snapshot(snap_state, 302, "12/21/2026 21:05:01")
                await self.at(600)
                self.assertEqual(self.done, [])

    async def test_a_stop_at_the_same_time_as_another_change_is_not_skipped(self):
        # paused and off share a second: the stop must not be passed over as "already known".
        await self.make()
        await self.armed_run()
        await self.close("refresh", 300)
        await self.reopen(300.5)
        await self.buffered("03", 301)
        await self.buffered("00", 301.5)
        await self.snapshot("02", 302)          # 21:00:00: older than both
        await self.delta("02", 320)
        await self.delta("04", 340)             # a 20 s run: never armed
        await self.at(600)
        self.assertEqual(self.done, [])

    async def test_same_state_twice_at_one_time_is_fine(self):
        await self.make()
        await self.armed_run()
        await self.close("refresh", 300)
        await self.reopen(300.5)
        await self.buffered("04", 301)
        await self.snapshot("04", 302, "12/21/2026 21:05:01")
        self.assertEqual(len(self.done), 1, self.done)

    async def test_a_newer_running_time_carries_on_and_is_logged(self):
        await self.make()
        await self.armed_run()
        await self.close("refresh", 300)
        with self.assertLogs("smarthq.connector.engine", "INFO") as logs:
            await self.reopen(301, "02", snap_time="12/21/2026 21:05:00")
        self.assertTrue(any("newer GE time" in r for r in logs.output), logs.output)
        await self.delta("04", 330)
        self.assertEqual(len(self.done), 1)


class ResumedRunFence(Base):
    """After a snapshot resumes a held run, a delayed live state change older than what is already known
    for the run is ignored before it touches the run; a later real finish still alerts once."""

    async def stale_then_real(self, snap_time, stale_sec):
        await self.make()
        await self.armed_run(start=10)
        await self.close("refresh", 300)
        await self.reopen(301, "02", snap_time=snap_time)
        self.clock.t = 302
        await self.w.handle(("delta", self.conn, MAC, d.STATE, "04", t_iso(stale_sec)))
        self.assertEqual(self.done, [], "a finish older than the run's known state")
        self.assertIn(SER, self.w.engine.candidates, "the run is not used up")
        await self.delta("04", 400)
        await self.delta("04", 401)
        await self.delta("00", 700)
        self.assertEqual(len(self.done), 1, self.done)
        self.assertEqual(self.done[0][1]["erd_time"], t_iso(400))

    async def test_a_stale_finish_after_a_resume_is_ignored(self):
        for snap_time, stale in (("12/21/2026 21:05:00", 290),     # older than the snapshot's running
                                 ("12/21/2026 21:00:00", 5)):      # older than the run's start
            with self.subTest(snap_time=snap_time, stale=stale):
                await self.stale_then_real(snap_time, stale)

    async def test_a_finish_older_than_a_newer_live_reading_is_ignored(self):
        await self.make()
        await self.armed_run(start=10, until=200)
        await self.at(250)
        await self.w.handle(("delta", self.conn, MAC, d.REMAINING, "003C", t_iso(250)))
        await self.close("refresh", 300)
        await self.reopen(301, "02")
        self.clock.t = 302
        await self.w.handle(("delta", self.conn, MAC, d.STATE, "04", t_iso(240)))
        self.assertEqual(self.done, [])
        await self.delta("04", 400)
        self.assertEqual(len(self.done), 1)


class CredentialsChangeWhileHeld(Base):
    async def test_new_token_while_held_clears(self):
        await self.make()

        async def no_client(token):
            return None
        self.w._run_client = no_client
        await self.armed_run()
        await self.close("refresh", 300)
        self.assertIsNotNone(self.w.engine.candidates[SER].held_at)
        await self.w._on_token("another")                     # new credentials or token: _stop_client
        self.assertNotIn(SER, self.w.engine.candidates)
        await self.reopen(301, "04", snap_time="12/21/2026 21:05:01")
        await self.at(600)
        self.assertEqual(self.done, [])

    async def test_another_account_while_held_clears(self):
        await self.make()
        await self.armed_run()
        await self.close("refresh", 300)
        self.conn += 1
        self.clock.t = 301
        await self.w.handle(("conn", self.conn, "b" * 64))
        self.assertNotIn(SER, self.w.engine.candidates)
        await self.w.handle(("list", self.conn, [item(MAC, "BDL Left")]))
        await self.snapshot("04", 302, "12/21/2026 21:05:01")
        self.assertEqual(self.done, [])


class ClientTagsItsGaps(unittest.IsolatedAsyncioTestCase):
    """The client says why it closed the socket, and every close puts one tagged gap on the queue."""

    class Ws:
        state = State.CLOSED

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

    async def run_once(self, why_setter):
        q = asyncio.Queue()
        c = cl.ReadOnlyClient(refresh_token="RT", queue=q, on_token=None)
        c._credentials = {"endpoint": "wss://%s:%d/" % cl.WS_AUTHORITY[1:]}
        real = cl.NoRedirectConnect
        cl.NoRedirectConnect = lambda *a, **k: self.Ws()

        async def ssl():
            return None

        async def boom():
            why_setter(c)
            raise cl.WebSocketException("closed")
        c._async_ensure_ssl_context, c._subscribe_all = ssl, boom
        try:
            await c._async_run_client()
        finally:
            cl.NoRedirectConnect = real
        entries = []
        while not q.empty():
            entries.append(q.get_nowait())
        return [e for e in entries if e[0] == "gap"], c

    async def test_refresh_recycle_and_drop_are_tagged(self):
        def refresh(c):
            c._gap_why = "refresh"   # what _proactive_once sets before closing

        gaps, c = await self.run_once(refresh)
        self.assertEqual([g[2] for g in gaps], ["refresh"])
        self.assertIsNone(c._gap_why, "spent on its own close")
        gaps, _ = await self.run_once(lambda c: None)
        self.assertEqual([g[2] for g in gaps], ["drop"])


if __name__ == "__main__":
    unittest.main()
