"""The laundry engine (plan v16.3 §1.5, §3.3, §4.2, §4.3): the M0b replay and the boundaries."""
import json
import os
import unittest

from smarthq.connector import decode as d
from smarthq.connector.engine import ARM_S, Engine, parse_time

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "m0b_replay.json")


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def item(mac, nickname="", online="ONLINE"):
    return {"applianceId": mac, "nickname": nickname, "online": online}


def snap(state="00", serial="SA000001N", kind="17", sub="00", time_="12/21/2026 21:00:00"):
    raw = serial.encode().hex().upper()
    raw = ("%02X" % len(serial)) + raw
    return [{"erd": d.SERIAL, "value": raw, "time": time_}, {"erd": d.TYPE, "value": kind, "time": time_},
            {"erd": d.STATE, "value": state, "time": time_}, {"erd": d.SUB_CYCLE, "value": sub, "time": time_}]


def kinds(out, what):
    return [a for a in out if a[0] == what]


class Replay(unittest.TestCase):
    def run_fixture(self, bind=True):
        with open(FIX, encoding="utf-8") as f:
            doc = json.load(f)
        clock = Clock()
        e = Engine(clock=clock, wall=lambda: 1_766_000_000 + clock.t)
        serials = {}
        for fr in doc["frames"]:
            if fr["kind"] == "snapshot":
                for it in fr["items"]:
                    if d.norm_erd(it["erd"]) == d.SERIAL:
                        serials[fr["mac"]] = d.serial(it["value"])
        if bind:
            e.set_bindings({s: 1 for s in serials.values()})
        drops = list(doc.get("drops") or ())
        out, conn = [], None
        for fr in doc["frames"]:
            while clock.t + 5 < fr["t"]:
                clock.t += 5
                out += e.tick()
            clock.t = fr["t"]
            if drops and drops[0] <= fr["t"]:
                drops.pop(0)
                out += e.gap()
            if fr["conn"] != conn:
                conn = fr["conn"]
                out += e.connected(conn)
            if fr["kind"] == "list":
                out += e.on_list(conn, [item(i["mac"], i.get("nickname", ""), i.get("online", "")) for i in fr["items"]])
            elif fr["kind"] == "snapshot":
                out += e.on_snapshot(conn, fr["mac"], fr["items"])
            else:
                out += e.on_delta(conn, fr["mac"], fr["erd"], fr["value"], fr["time"])
        return e, out, serials

    def test_exactly_one_finish(self):
        e, out, serials = self.run_fixture()
        fins = kinds(out, "finish")
        self.assertEqual(len(fins), 1, fins)
        f = fins[0][1]
        self.assertEqual(f["serial"], serials["D828C9000001"])
        self.assertIsNone(f["started_at"], "the run started before we connected: start unknown")
        self.assertAlmostEqual(f["finished_at"], parse_time("12/21/2026 21:16:17"), delta=1)
        self.assertEqual(kinds(out, "fault"), [])
        self.assertEqual(kinds(out, "removed"), [])
        self.assertEqual(kinds(out, "recycle"), [])

    def test_unbound_machines_never_finish(self):
        _, out, _ = self.run_fixture(bind=False)
        self.assertEqual(kinds(out, "finish"), [])

    def test_names_and_kinds(self):
        e, _, serials = self.run_fixture()
        m = e.machines["D828C9000002"]
        self.assertEqual((m.nickname, m.kind), ("BDL Left", "combo"))
        self.assertEqual(e.reading(serials["D828C9000002"])[0], "fresh")


class Boundaries(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.e = Engine(clock=self.clock, wall=lambda: 1_766_000_000 + self.clock.t)
        self.e.set_bindings({"SA000001N": 7})
        self.e.connected(1)
        self.e.on_list(1, [item("D828C9000001", "Left")])
        self.out = self.e.on_snapshot(1, "D828C9000001", snap("00"))

    def at(self, t):
        self.clock.t = t
        return self.e.tick()

    def delta(self, erd, value, t, conn=1):
        self.clock.t = t
        return self.e.on_delta(conn, "D828C9000001", erd, value, None)

    def run_for(self, secs, start=10):
        self.delta(d.STATE, "02", start)
        out = []
        t = start
        while t < start + secs:
            t += 5
            out += self.at(t)
        return out + self.delta(d.STATE, "04", start + secs)

    def test_live_start_is_known(self):
        self.clock.t = 10
        out = self.e.on_delta(1, "D828C9000001", d.STATE, "02", "2026-12-21T21:00:00.000Z")
        c = self.e.candidates["SA000001N"]
        self.assertTrue(c.start_known)
        self.assertEqual(c.started_at, parse_time("2026-12-21T21:00:00.000Z"))
        self.assertEqual(c.gen, 7)
        self.assertEqual(kinds(out, "report"), [("report", "SA000001N")])

    def test_short_run_sends_nothing(self):
        out = self.run_for(ARM_S - 5)
        self.assertEqual(kinds(out, "finish"), [])

    def test_armed_run_finishes_once(self):
        out = self.run_for(ARM_S + 5)
        self.assertEqual(len(kinds(out, "finish")), 1)
        self.assertEqual(kinds(out, "finish")[0][1]["gen"], 7)
        self.assertEqual(kinds(self.delta(d.STATE, "04", 200), "finish"), [], "no second finish")

    def test_pause_does_not_count(self):
        self.delta(d.STATE, "02", 10)
        self.delta(d.STATE, "03", 40)
        self.at(500)
        out = self.delta(d.STATE, "04", 501)
        self.assertEqual(kinds(out, "finish"), [], "30 s running, then paused: not armed")

    def test_gap_clears_an_armed_run(self):
        self.run_for(0)
        self.delta(d.STATE, "02", 300)
        self.at(400)
        self.e.gap()
        self.assertEqual(self.e.missed, 1)
        self.e.connected(2)
        self.e.on_list(2, [item("D828C9000001")])
        self.e.on_snapshot(2, "D828C9000001", snap("02"))
        out = self.delta(d.STATE, "04", 420, conn=2)
        self.assertEqual(kinds(out, "finish"), [], "a run that crossed a gap isn't reported")

    def test_binding_change_clears_the_run(self):
        self.delta(d.STATE, "02", 10)
        self.at(100)
        out = self.e.set_bindings({"SA000001N": 8})
        self.assertEqual(kinds(out, "snapshot"), [("snapshot", "D828C9000001")])
        out = self.delta(d.STATE, "04", 200)
        self.assertEqual(kinds(out, "finish"), [])

    def test_snapshot_not_asked_for_is_dropped(self):
        before = dict(self.e.machines["D828C9000001"].values)
        self.e.on_snapshot(1, "D828C9000001", snap("02"))
        self.assertEqual(self.e.machines["D828C9000001"].values, before)

    def test_snapshot_from_an_old_binding_is_dropped(self):
        self.e.machines["D828C9000001"].pending = None
        self.e.on_list(1, [item("D828C9000001")])  # already snapped on this connection: no ask
        m = self.e.machines["D828C9000001"]
        m.snap_conn = None
        self.e.on_list(1, [item("D828C9000001")])
        self.e.bindings["SA000001N"] = 9           # rebound while the snapshot was in flight
        out = self.e.on_snapshot(1, "D828C9000001", snap("02"))
        self.assertEqual(kinds(out, "snapshot"), [("snapshot", "D828C9000001")])
        self.assertNotIn("SA000001N", self.e.candidates)

    def in_flight(self):
        """A snapshot asked for on this connection whose reply hasn't arrived."""
        m = self.e.machines["D828C9000001"]
        m.snap_conn = None
        out = self.e.on_list(1, [item("D828C9000001")])
        self.assertEqual(kinds(out, "snapshot"), [("snapshot", "D828C9000001")])
        self.assertIsNotNone(m.pending)
        return m

    def test_rebind_with_a_snapshot_in_flight_discards_the_late_reply(self):
        m = self.in_flight()
        out = self.e.set_bindings({"SA000001N": 8})
        self.assertEqual(kinds(out, "snapshot"), [], "no second request under the same ID while one is out")
        # The late reply to the old request (asked under binding 7) shows a run: it must not be taken.
        out = self.e.on_snapshot(1, "D828C9000001", snap("02"))
        self.assertEqual(kinds(out, "snapshot"), [("snapshot", "D828C9000001")], "asked again after the drain")
        self.assertNotIn("SA000001N", self.e.candidates)
        self.assertEqual(kinds(out, "report"), [])
        # The reply to the new request is taken, under the new binding.
        out = self.e.on_snapshot(1, "D828C9000001", snap("02"))
        self.assertEqual(self.e.candidates["SA000001N"].gen, 8)
        self.assertEqual(kinds(out, "report"), [("report", "SA000001N")])
        self.assertFalse(m.reask)

    def test_two_rebinds_in_flight_still_one_request(self):
        self.in_flight()
        out = self.e.set_bindings({"SA000001N": 8}) + self.e.set_bindings({"SA000001N": 9})
        self.assertEqual(kinds(out, "snapshot"), [])
        out = self.e.on_snapshot(1, "D828C9000001", snap("02"))
        self.assertEqual(kinds(out, "snapshot"), [("snapshot", "D828C9000001")])
        self.e.on_snapshot(1, "D828C9000001", snap("02"))
        self.assertEqual(self.e.candidates["SA000001N"].gen, 9)

    def test_buffer_overflow_in_flight_discards_the_late_reply(self):
        from smarthq.connector.engine import BUFFER_MAX
        m = self.in_flight()
        out = []
        for i in range(BUFFER_MAX + 1):
            out += self.e.on_delta(1, "D828C9000001", d.SUB_CYCLE, "%02X" % (i % 5), None)
        self.assertEqual(kinds(out, "snapshot"), [])
        self.assertTrue(m.reask)
        out = self.e.on_snapshot(1, "D828C9000001", snap("02"))
        self.assertEqual(kinds(out, "snapshot"), [("snapshot", "D828C9000001")])
        self.assertNotIn("SA000001N", self.e.candidates)

    def test_a_gap_clears_the_drain(self):
        m = self.in_flight()
        self.e.set_bindings({"SA000001N": 8})
        self.e.gap()
        self.assertFalse(m.reask)
        self.e.connected(2)
        out = self.e.on_list(2, [item("D828C9000001")])
        self.assertEqual(kinds(out, "snapshot"), [("snapshot", "D828C9000001")])
        self.e.on_snapshot(2, "D828C9000001", snap("02"))
        self.assertEqual(self.e.candidates["SA000001N"].gen, 8)
    def test_removed_after_two_lists(self):
        self.assertEqual(kinds(self.e.on_list(1, []), "removed"), [])
        self.assertEqual(kinds(self.e.on_list(1, []), "removed"), [("removed", "SA000001N")])
        self.assertIsNone(self.e.reading("SA000001N"))
        self.e.on_list(1, [item("D828C9000001")])
        self.assertNotIn("SA000001N", self.e.removed)

    def test_live_fault_alerts_snapshot_fault_only_signals(self):
        out = self.delta(d.STATE, "08", 20)
        self.assertEqual(kinds(out, "signal"), [("signal", "SA000001N", "drain_timeout")])
        self.assertEqual(len(kinds(out, "fault")), 1)
        out = self.delta(d.STATE, "00", 30)
        self.assertEqual(kinds(out, "signal"), [("signal", "SA000001N", None)])
        e = Engine(clock=self.clock)
        e.set_bindings({"SA000001N": 1})
        e.connected(1)
        e.on_list(1, [item("D828C9000001")])
        out = e.on_snapshot(1, "D828C9000001", snap("08"))
        self.assertEqual(kinds(out, "signal"), [("signal", "SA000001N", "drain_timeout")])
        self.assertEqual(kinds(out, "fault"), [], "a fault seen in a snapshot is not news")

    def test_snapshot_timeout_recycles_and_reports_unknown_once(self):
        self.delta(d.STATE, "02", 10)
        self.e.set_bindings({"SA000001N": 8})
        out = self.at(40)
        self.assertIn(("recycle", "snapshot timeout"), out)
        self.assertIn(("unknown", "SA000001N"), out)
        self.assertEqual(self.e.reading("SA000001N")[0], "unknown")
        self.assertIsNone(self.e.reading("SA000001N"))

    def test_offline_reported_once(self):
        out = self.e.on_list(1, [item("D828C9000001", online="OFFLINE")])
        self.assertEqual(kinds(out, "report"), [("report", "SA000001N")])
        self.assertEqual(self.e.reading("SA000001N")[0], "offline")
        self.assertIsNone(self.e.reading("SA000001N"))

    def test_stale_socket_is_not_fresh(self):
        self.assertEqual(self.e.reading("SA000001N")[0], "fresh")
        self.clock.t = 200
        self.assertIsNone(self.e.reading("SA000001N"))


class DecodeTests(unittest.TestCase):
    def test_tables(self):
        self.assertEqual(d.state("02"), "running")
        self.assertEqual(d.state("7F"), "unknown")
        self.assertEqual(d.phase("80"), "dry")
        self.assertEqual(d.phase("63"), "other")
        self.assertEqual(d.fault_code("08"), "drain_timeout")
        self.assertEqual(d.fault_code("02"), None)
        self.assertEqual(d.kind("17"), "combo")
        self.assertEqual(d.norm_erd("0X2000"), "0x2000")
        self.assertIsNone(d.norm_erd("0x12345"))
        self.assertEqual(d.seconds("FFFF"), None)

    def test_serial_and_model(self):
        self.assertEqual(d.serial("0953413030303030334E" + "00" * 22), "SA000003N")
        self.assertEqual(d.ascii_erd("0C50465139374853505630445300"), "PFQ97HSPV0DS")
        self.assertEqual(d.serial("00"), "")
        self.assertEqual(d.serial("ZZ"), "")

    def test_reading_has_every_key(self):
        r = d.reading({d.STATE: "02", d.TYPE: "02", d.REMAINING: "003C", d.REMOTE: "01"})
        self.assertEqual(r["state"], "running")
        self.assertEqual(r["remaining_s"], 60)
        self.assertIs(r["smarthq_remote_status"], True)
        done = d.reading({d.STATE: "04", d.REMAINING: "003C"})
        self.assertIsNone(done["remaining_s"])


if __name__ == "__main__":
    unittest.main()
