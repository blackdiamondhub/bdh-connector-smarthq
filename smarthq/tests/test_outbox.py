"""The alerts outbox (plan v16.3 §0.5.8, §4.1, §4.4, §4.6): cadence, the fence, spoken spend/restore,
night and pop-ups."""
import os
import tempfile
import unittest
from collections import namedtuple

from smarthq.connector import outbox as ob
from smarthq.connector import texts
from smarthq.connector.store import Store

Ref = namedtuple("Ref", "key type name extends local_id binding_gen")


class FakeHub:
    def __init__(self):
        self.refs = [Ref("laundry_left", "laundry/1", "BDL Left", "smarthq.laundry/1", "SA000001N", 3),
                     Ref("laundry_right", "laundry/1", "BDL Right", "smarthq.laundry/1", "SA000002N", 1)]
        self.settings = {"phone_alerts": ["done", "fault", "signin"], "announce": True, "speakers": ["sonos:1"],
                         "show_on_screens": True, "message": "The laundry cycle on {machine} has completed.",
                         "volume": 40}
        self.q = (False, True)
        self.phone_ok = True
        self.not_sent = 0
        self.phones, self.spoken, self.popups = [], [], []
        self.mine_calls = 0
        self.down = False          # the broker is unreachable and the SDK has nothing cached: every call raises
        self.settings_down = False  # only fresh settings reads fail; the SDK's cache still answers setting()
        self.popup_fail = 0         # the hub is known not to have it (NotDelivered)
        self.popup_lost = 0         # the hub took it, but the reply was lost
        self.popup_crash = 0        # the hub took it, then the worker died before the outcome was written
        self.on_call = None         # called with the method name before every broker call

    def _up(self, name=""):
        if self.on_call is not None:
            self.on_call(name)
        if self.down:
            raise ConnectionError("broker down")

    def mine(self):
        self._up("mine")
        self.mine_calls += 1
        if self.refs is None:
            raise OSError("hub busy")
        return list(self.refs)

    def setting(self, key, default):
        self._up("setting")
        return self.settings.get(key, default)

    def setting_strict(self, key, default):
        self._up("setting_strict")
        if self.settings_down:
            raise ob.Unknown(key)
        return self.settings.get(key, default)

    def quiet(self):
        self._up("quiet")
        return self.q

    def phone(self, title, message, key, priority):
        self._up("phone")
        self.phones.append((title, message, key, priority))
        return self.phone_ok

    def announce(self, text, speakers, volume):
        self._up("announce")
        if self.not_sent:
            self.not_sent -= 1
            raise ob.NotSent()
        self.spoken.append((text, tuple(speakers), volume))
        return {s: "played" for s in speakers}

    def popup(self, **kw):
        self._up("popup")
        if self.popup_fail:
            self.popup_fail -= 1
            raise ob.NotDelivered("unavailable")
        self.popups.append(kw)
        if self.popup_crash:
            self.popup_crash -= 1
            raise Crash("worker died after the hub took the pop-up")
        if self.popup_lost:
            self.popup_lost -= 1
            raise TimeoutError("no reply")

    def silent(self):
        self._up("silent")
        return "none"


class Clock:
    def __init__(self, t=1_766_350_000.0):
        self.t = t

    def __call__(self):
        return self.t


def fin(serial="SA000001N", gen=3, cid="c1", at=None):
    return {"serial": serial, "gen": gen, "candidate_id": cid, "started_at": None, "finished_at": at,
            "erd_time": "2026-12-21T21:16:17.000Z", "cycle": None}


class Base(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.hub = FakeHub()
        self.store = Store(os.path.join(tempfile.mkdtemp(), "s.json"))
        self.acct = "epoch-1"
        self.current = {"fault": True, "signin": True}
        self.box = self.outbox(self.store)

    def outbox(self, store):
        return ob.Outbox(store, self.hub, wall=self.clock, account=lambda: self.acct,
                         signin_current=lambda r, o: self.current["signin"],
                         fault_current=lambda s, f: self.current["fault"])

    def tick_until(self, t, step=1):
        while self.clock.t < t:
            self.clock.t += step
            self.box.tick()

    def finish(self, **kw):
        f = fin(at=self.clock.t, **kw)
        return self.box.finish(f)


class PhoneTests(Base):
    def test_done_push_text_and_key(self):
        self.finish()
        self.box.tick()
        (title, body, key, prio), = self.hub.phones
        self.assertEqual(title, "Laundry done")
        self.assertTrue(body.startswith("BDL Left finished at "))
        self.assertEqual(key, "done:SA000001N:c1")
        self.assertEqual(prio, "default")
        self.box.tick()
        self.assertEqual(len(self.hub.phones), 1, "sent once")
        self.assertIn("done:SA000001N:c1", self.store.data["sent"])

    def test_cadence_and_expiry(self):
        self.hub.phone_ok = False
        self.hub.settings["announce"] = False
        start = self.clock.t
        self.finish()
        self.tick_until(start + 1900, step=5)
        self.assertEqual(len(self.hub.phones), ob.PHONE_MAX)
        self.assertEqual(self.store.data["outbox"], [], "expired after 30 min or 9 tries")

    def test_cadence_steps(self):
        self.hub.phone_ok = False
        self.hub.settings["announce"] = False
        start = self.clock.t
        times = []
        orig = self.hub.phone

        def rec(*a):
            times.append(round(self.clock.t - start))
            return orig(*a)
        self.hub.phone = rec
        self.finish()
        self.tick_until(start + 800, step=1)
        self.assertEqual(times[:6], [1, 15, 60, 120, 420, 720])

    def test_night_is_low_priority_and_unknown_counts_as_night(self):
        for q in ((True, True), (None, False)):
            self.hub.q = q
            self.hub.phones.clear()
            self.finish(cid="n" + str(q[0]))
            self.box.tick()
            self.assertEqual(self.hub.phones[-1][3], "low")

    def test_unticked_types_are_not_queued(self):
        self.hub.settings["phone_alerts"] = ["signin"]
        self.hub.settings["announce"] = False
        self.assertEqual([i["delivery"] for i in self.finish()], ["popup"])
        self.assertEqual(self.store.data["outbox"], [], "the pop-up went out at once")
        self.tick_until(self.clock.t + 120)
        self.assertEqual((self.hub.phones, self.hub.spoken), ([], []))

    def test_signin_is_phone_only(self):
        self.box.signin("bad_credentials", "occ1", "mac")
        self.box.tick()
        (title, body, key, _), = self.hub.phones
        self.assertEqual(title, texts.SIGNIN_TITLE)
        self.assertEqual(key, "signin:bad_credentials:mac:occ1")
        self.assertEqual(self.hub.spoken, [])
        self.assertEqual(self.hub.popups, [])
        self.assertEqual(self.hub.mine_calls, 0, "a sign-in push needs no fence on machines")

    def test_signin_takes_the_account_push_intent_in_the_same_write(self):
        # Review r6 item 2: the item and the cleared intent land together; a replay is a no-op.
        intent = {"reason": "signed_out", "occurrence_id": "occ1", "cred_mac": "mac", "retry_at": None}
        self.store.commit(lambda d: d["account"].__setitem__("push", dict(intent)))
        writes = []
        orig = self.store._write
        self.store._write = lambda data: (writes.append(data), orig(data))
        self.box.signin("signed_out", "occ1", "mac")
        self.assertEqual(len(writes), 1)
        self.assertIsNone(writes[0]["account"]["push"])
        self.assertEqual([i["key"] for i in writes[0]["outbox"]], ["signin:signed_out:mac:occ1"])
        self.box.signin("signed_out", "occ1", "mac")      # replayed after a restart
        self.assertEqual(len(self.store.data["outbox"]), 1)
        self.store._write = orig

    def test_signin_unticked_still_takes_the_intent(self):
        self.hub.settings["phone_alerts"] = ["done"]
        self.store.commit(lambda d: d["account"].__setitem__("push", {"occurrence_id": "occ1"}))
        self.box.signin("signed_out", "occ1", "mac")
        self.assertIsNone(self.store.data["account"]["push"])
        self.assertEqual(self.store.data["outbox"], [])

    def test_signin_superseded_is_dropped(self):
        self.box.signin("refused", "occ1", "mac", retry_at=self.clock.t + 900)
        self.current["signin"] = False
        self.box.tick()
        self.assertEqual(self.hub.phones, [])
        self.assertEqual(self.store.data["outbox"], [])

    def test_restart_keeps_pending_items(self):
        self.hub.phone_ok = False
        self.hub.settings["announce"] = False
        self.finish()
        self.box.tick()
        again = Store(self.store.path)
        self.assertEqual(len(again.data["outbox"]), 1)
        self.assertEqual(again.data["outbox"][0]["attempts"], 1)

    def test_same_event_is_queued_once(self):
        self.finish()
        self.finish()
        self.assertEqual(len([i for i in self.store.data["outbox"] if i["delivery"] == "phone"]), 1)


class FenceTests(Base):
    def test_rebound_drops(self):
        self.finish()
        self.hub.refs[0] = self.hub.refs[0]._replace(binding_gen=4)
        self.tick_until(self.clock.t + 70)
        self.assertEqual(self.hub.phones, [])
        self.assertEqual(self.store.data["outbox"], [])

    def test_listen_off_drops(self):
        self.finish()
        self.hub.refs = self.hub.refs[1:]
        self.tick_until(self.clock.t + 70)
        self.assertEqual(self.hub.phones, [])
        self.assertEqual(self.store.data["outbox"], [])

    def test_hub_unreachable_holds(self):
        self.hub.settings["announce"] = False
        self.finish()
        refs, self.hub.refs = self.hub.refs, None
        self.box.tick()
        self.assertEqual(self.hub.phones, [])
        self.assertEqual(len(self.store.data["outbox"]), 1)
        self.hub.refs = refs
        self.tick_until(self.clock.t + 20)
        self.assertEqual(len(self.hub.phones), 1)

    def test_account_change_drops(self):
        self.finish()
        self.acct = "epoch-2"
        self.box.tick()
        self.assertEqual(self.hub.phones, [])

    def restart(self):
        """A full worker restart: a new Store read from disk and a new Outbox."""
        self.store = Store(self.store.path)
        self.box = self.outbox(self.store)

    def test_restart_without_a_credential_change_delivers(self):
        self.hub.settings["announce"] = False
        self.hub.phone_ok = False
        self.finish()
        self.box.tick()
        self.hub.phone_ok = True
        self.restart()
        self.acct = None                 # the credentials aren't read yet: hold, don't drop
        self.tick_until(self.clock.t + 20)
        self.assertEqual(len(self.hub.phones), 1)
        self.assertEqual(len(self.store.data["outbox"]), 1)
        self.acct = "epoch-1"            # same credentials: same persisted epoch
        self.tick_until(self.clock.t + 20)
        self.assertEqual(len(self.hub.phones), 2)
        self.assertEqual(self.store.data["outbox"], [])

    def test_restart_with_a_credential_change_drops(self):
        self.hub.settings["announce"] = False
        self.hub.phone_ok = False
        self.finish()
        self.box.tick()
        self.hub.phone_ok = True
        self.restart()
        self.acct = "epoch-2"
        self.tick_until(self.clock.t + 20)
        self.assertEqual(len(self.hub.phones), 1, "only the attempt before the restart")
        self.assertEqual(self.store.data["outbox"], [])

    def test_a_finish_from_other_credentials_is_not_queued_or_popped_up(self):
        f = dict(fin(at=self.clock.t), account="epoch-0")
        self.assertEqual(self.box.finish(f), [])
        self.assertEqual(self.store.data["outbox"], [])
        self.assertEqual(self.hub.popups, [])
        fl = {"serial": "SA000001N", "gen": 3, "fault_id": "f1", "code": "drain_timeout", "at": self.clock.t,
              "account": "epoch-0"}
        self.assertEqual(self.box.fault(fl), [])
        self.assertEqual(self.hub.popups, [])

    def test_popup_needs_a_known_account(self):
        self.acct = None
        self.box.finish(dict(fin(at=self.clock.t), account="epoch-1"))
        self.assertEqual(self.hub.popups, [])

    def test_removed_machine_drops(self):
        self.finish()
        self.store.commit(lambda d: d["removed"].append("SA000001N"))
        self.box.tick()
        self.assertEqual(self.hub.phones, [])

    def test_cleared_fault_drops(self):
        self.box.fault({"serial": "SA000001N", "gen": 3, "fault_id": "f1", "code": "drain_timeout",
                        "at": self.clock.t})
        self.current["fault"] = False
        self.box.tick()
        self.assertEqual(self.hub.phones, [])
        self.assertEqual(self.hub.spoken, [])

    def test_hub_name_is_used(self):
        self.hub.refs[0] = self.hub.refs[0]._replace(name="Laundry room")
        self.finish()
        self.box.tick()
        self.assertTrue(self.hub.phones[0][1].startswith("Laundry room "))


class SpokenTests(Base):
    def test_announced_with_the_popup(self):
        """#14: the spoken "done" is due when the pop-up is shown and goes out on the next outbox tick, well
        inside the pop-up's time on screen; it never waits for a second finish."""
        from smarthq.connector import worker
        self.hub.settings["phone_alerts"] = []
        start = self.clock.t
        self.finish()
        self.assertEqual(len(self.hub.popups), 1, "the pop-up is shown when the finish is saved")
        (row,) = self.store.data["outbox"]
        self.assertEqual((row["delivery"], row["next_at"]), ("spoken", start), "due at the finish")
        self.box.tick()                            # the next tick, same second
        (text, _, _), = self.hub.spoken
        self.assertEqual(text, "The laundry cycle on BDL Left has completed.")
        self.assertEqual(self.store.data["outbox"], [])
        self.assertLess(worker.OUTBOX_S, texts.POPUP_TTL_S, "spoken while the pop-up is still up")

    def test_every_spoken_item_is_due_with_its_popup(self):
        """The class of #14: no alert type's announcement is due later than its pop-up."""
        items = self.finish() + self.box.fault({"serial": "SA000001N", "gen": 3, "fault_id": "f1",
                                                "code": "drain_timeout", "at": self.clock.t})
        due = {(i["type"], i["delivery"]): i["next_at"] for i in items}
        for kind in ("done", "fault"):
            self.assertEqual(due[(kind, "spoken")], due[(kind, "popup")], kind)

    def test_finishes_due_together_are_said_once(self):
        self.hub.settings["phone_alerts"] = []
        self.finish()
        self.finish(serial="SA000002N", gen=1, cid="c2")
        self.box.tick()
        (text, spk, vol), = self.hub.spoken
        self.assertEqual(text, "The laundry cycle on BDL Left has completed. "
                               "The laundry cycle on BDL Right has completed.")
        self.assertEqual((spk, vol), (("sonos:1",), 40))
        self.tick_until(self.clock.t + 200)
        self.assertEqual(len(self.hub.spoken), 1, "spoken at most once")

    def test_a_later_finish_is_not_held_back_or_merged(self):
        self.hub.settings["phone_alerts"] = []
        self.finish()
        self.box.tick()
        self.clock.t += 20
        self.finish(serial="SA000002N", gen=1, cid="c2")
        self.box.tick()
        self.assertEqual([t for t, _, _ in self.hub.spoken],
                         ["The laundry cycle on BDL Left has completed.",
                          "The laundry cycle on BDL Right has completed."])
        self.tick_until(self.clock.t + 200)
        self.assertEqual(len(self.hub.spoken), 2)

    def test_not_sent_is_retried_twice(self):
        self.hub.settings["phone_alerts"] = []
        self.hub.not_sent = 5
        self.finish()
        self.tick_until(self.clock.t + 400)
        self.assertEqual(self.hub.spoken, [])
        self.assertEqual(self.store.data["outbox"], [])
        self.hub.not_sent = 1
        self.finish(cid="c9")
        self.tick_until(self.clock.t + 100)
        self.assertEqual(len(self.hub.spoken), 1)

    def test_spent_before_dispatch(self):
        self.hub.settings["phone_alerts"] = []
        self.finish()
        seen = []

        def boom(text, speakers, volume):
            seen.append([i["state"] for i in self.store.data["outbox"]])
            raise RuntimeError("lost reply")
        self.hub.announce = boom
        self.tick_until(self.clock.t + 1)
        self.assertEqual(seen, [["spent"]])
        self.tick_until(self.clock.t + 400)
        self.assertEqual(len(seen), 1, "a reply we never got is not retried")

    def test_nothing_spoken_at_night_or_unknown(self):
        self.hub.settings["phone_alerts"] = []
        for q in ((True, True), (None, False), (False, False)):
            self.hub.q = q
            self.finish(cid=str(q))
            self.tick_until(self.clock.t + 1)
        self.assertEqual(self.hub.spoken, [])
        self.assertEqual(self.store.data["outbox"], [])

    def test_fault_spoken_now(self):
        self.hub.settings["phone_alerts"] = []
        self.box.fault({"serial": "SA000001N", "gen": 3, "fault_id": "f1", "code": "drain_timeout",
                        "at": self.clock.t})
        self.box.tick()
        self.assertEqual(self.hub.spoken[0][0], "The laundry cycle on BDL Left stopped: the water didn't drain.")

    def test_split_announcement_retries_only_the_unplayed_part(self):
        self.hub.settings["phone_alerts"] = []
        self.hub.settings["message"] = "The laundry cycle on {machine} has completed. " + "Please empty it. " * 6
        self.finish()
        self.finish(serial="SA000002N", gen=1, cid="c2")
        calls = []
        orig = self.hub.announce

        def first_plays_second_not_sent(text, speakers, volume):
            calls.append(text)
            if len(calls) == 2:
                raise ob.NotSent()
            return orig(text, speakers, volume)
        self.hub.announce = first_plays_second_not_sent
        self.tick_until(self.clock.t + 1)
        self.assertEqual(len(calls), 2, "the batch was split by the TTS limit")
        self.assertIn("BDL Left", self.hub.spoken[0][0])
        left = [i for i in self.store.data["outbox"] if i["serial"] == "SA000001N"]
        right = [i for i in self.store.data["outbox"] if i["serial"] == "SA000002N"]
        self.assertEqual(left, [], "the played part is settled")
        self.assertEqual(len(right), 1)
        self.assertEqual((right[0]["state"], right[0]["attempts"]), ("pending", 1))
        self.tick_until(self.clock.t + 20)
        self.assertEqual(len(self.hub.spoken), 2)
        self.assertIn("BDL Right", self.hub.spoken[1][0])
        self.assertNotIn("BDL Left", self.hub.spoken[1][0], "what was played isn't said again")
        self.tick_until(self.clock.t + 300)
        self.assertEqual(len(self.hub.spoken), 2)

    def test_no_speakers_no_items(self):
        self.hub.settings["speakers"] = []
        self.hub.settings["phone_alerts"] = []
        self.assertEqual([i["delivery"] for i in self.finish()], ["popup"])
        self.assertEqual(self.store.data["outbox"], [])


class PopupTests(Base):
    def test_day_popup(self):
        self.hub.settings["announce"] = False
        self.finish()
        p, = self.hub.popups
        self.assertEqual(p["ttl"], 15)
        self.assertEqual(p["key"], "done:SA000001N:2026-12-21T21:16:17.000Z")
        self.assertEqual(p["title"], "Laundry done")
        self.assertEqual(p["message"], "The laundry cycle on BDL Left has completed.")
        self.assertTrue(p["body"].startswith("BDL Left · finished at "))
        self.assertIsNone(p["sound"])
        self.assertTrue(p["wake"])
        self.assertFalse(p["admins_only"])

    def test_silent_when_speech_follows(self):
        self.finish()
        self.assertEqual(self.hub.popups[0]["sound"], "none")

    def test_night_never_wakes(self):
        for q in ((True, True), (None, False)):
            self.hub.q = q
            self.hub.popups.clear()
            self.finish(cid=str(q))
            p, = self.hub.popups
            self.assertFalse(p["wake"])
            self.assertEqual(p["sound"], "none")

    def test_fault_popup_fixed_text(self):
        self.box.fault({"serial": "SA000001N", "gen": 3, "fault_id": "f1", "code": "laundry_fault",
                        "at": self.clock.t, "erd_time": "x"})
        p, = self.hub.popups
        self.assertEqual(p["title"], "Laundry stopped")
        self.assertEqual(p["tone"], "warn")
        self.assertEqual(p["message"], "The laundry cycle on BDL Left stopped with a fault. "
                                       "Check the machine's display.")
        self.assertIn("stopped at", p["body"])

    def test_late_or_unbound_or_off(self):
        self.box.finish(fin(at=self.clock.t - 1801))
        self.box.finish(fin(serial="SA000009N", at=self.clock.t))
        self.hub.settings["show_on_screens"] = False
        self.finish(cid="c3")
        self.assertEqual(self.hub.popups, [])


class BrokerDownTests(Base):
    """§5.3 G-finish: a finish or fault while the broker is down, with nothing cached, is saved before any
    broker call and delivered once the hub is back; what goes out follows the last-known settings, then
    the defaults."""

    def fault_event(self):
        return {"serial": "SA000001N", "gen": 3, "fault_id": "f1", "code": "laundry_fault", "at": self.clock.t,
                "erd_time": "2026-12-21T21:30:00.000Z"}

    def test_finish_with_nothing_cached_is_kept_and_shown_later(self):
        self.hub.down = True
        f = fin(at=self.clock.t)
        items = self.box.finish(f, also=lambda d: d.__setitem__("run_marker", "c1"))
        self.assertEqual([i["delivery"] for i in items], ["popup"], "defaults: pop-up only")
        again = Store(self.store.path)            # it is on disk, with the run update, in one write
        self.assertEqual(again.data.get("run_marker"), "c1")
        self.assertEqual([i["key"] for i in again.data["outbox"]], ["popup:done:SA000001N:c1"])
        self.tick_until(self.clock.t + 120)
        self.assertEqual(self.hub.popups, [], "held while the hub can't answer")
        self.hub.down = False
        self.tick_until(self.clock.t + 20)
        p, = self.hub.popups
        self.assertEqual(p["key"], "done:SA000001N:2026-12-21T21:16:17.000Z")
        self.assertEqual(p["message"], "The laundry cycle on BDL Left has completed.")
        self.assertEqual(self.store.data["outbox"], [])
        self.assertIn("popup:done:SA000001N:c1", self.store.data["sent"])
        self.tick_until(self.clock.t + 60)
        self.assertEqual(len(self.hub.popups), 1, "shown once")

    def test_fault_with_nothing_cached_is_kept_and_shown_later(self):
        self.hub.down = True
        items = self.box.fault(self.fault_event())
        self.assertEqual([i["key"] for i in items], ["popup:fault:SA000001N:f1"])
        self.assertEqual(len(Store(self.store.path).data["outbox"]), 1)
        self.hub.down = False
        self.tick_until(self.clock.t + 20)
        p, = self.hub.popups
        self.assertEqual(p["key"], "fault:SA000001N:2026-12-21T21:30:00.000Z")
        self.assertEqual(p["title"], "Laundry stopped")
        self.assertEqual(self.store.data["outbox"], [])

    def test_last_known_settings_are_used_across_a_restart(self):
        self.finish(cid="c0")                     # the hub answers: its settings are remembered
        self.tick_until(self.clock.t + 120)
        self.hub.phones.clear()
        self.hub.spoken.clear()
        self.hub.popups.clear()
        self.store = Store(self.store.path)
        self.box = self.outbox(self.store)
        self.hub.down = True
        items = self.box.finish(fin(at=self.clock.t))
        self.assertEqual(sorted(i["delivery"] for i in items), ["phone", "popup", "spoken"])
        self.hub.down = False
        self.tick_until(self.clock.t + 120)
        self.assertEqual([k for _, _, k, _ in self.hub.phones], ["done:SA000001N:c1"])
        self.assertEqual(len(self.hub.spoken), 1)
        self.assertEqual(len(self.hub.popups), 1)
        self.assertEqual(self.store.data["outbox"], [])

    def test_a_setting_turned_off_meanwhile_is_honoured_when_sent(self):
        self.hub.down = True
        self.box.finish(fin(at=self.clock.t))
        self.hub.down = False
        self.hub.settings["show_on_screens"] = False
        self.tick_until(self.clock.t + 20)
        self.assertEqual(self.hub.popups, [])
        self.assertEqual(self.store.data["outbox"], [])

    def test_a_popup_the_hub_did_not_take_is_retried_then_given_up_when_late(self):
        self.hub.settings["announce"] = False
        self.hub.popup_fail = 1
        self.finish()
        self.assertEqual(self.hub.popups, [])
        self.tick_until(self.clock.t + ob.POPUP_RETRY_S + 1)
        self.assertEqual(len(self.hub.popups), 1)
        self.hub.down = True
        self.finish(cid="c2")
        self.tick_until(self.clock.t + ob.POPUP_LATE_S + 30, step=15)
        self.hub.down = False
        self.tick_until(self.clock.t + 30)
        self.assertEqual(len(self.hub.popups), 1, "too late to show")
        self.assertEqual(self.store.data["outbox"], [])


class Crash(BaseException):
    """The process dies here (nothing in the outbox catches it)."""


class SaveFirstTests(Base):
    """Review r8 item 1: an event and its run update are on disk before the first broker call."""

    def fault_event(self):
        return {"serial": "SA000001N", "gen": 3, "fault_id": "f1", "code": "laundry_fault", "at": self.clock.t,
                "erd_time": "2026-12-21T21:30:00.000Z"}

    def first_call_sees(self, run):
        seen = []

        def look(name):
            if not seen:
                seen.append((name, Store(self.store.path).data))
        self.hub.on_call = look
        run()
        self.hub.on_call = None
        (name, disk), = seen
        return name, disk

    def test_finish_is_saved_before_the_first_broker_call(self):
        name, disk = self.first_call_sees(
            lambda: self.box.finish(fin(at=self.clock.t), also=lambda d: d.__setitem__("run_marker", "c1")))
        self.assertEqual(disk.get("run_marker"), "c1", f"run update not saved before {name}")
        self.assertEqual([i["key"] for i in disk["outbox"]], ["event:done:SA000001N:c1"])

    def test_fault_is_saved_before_the_first_broker_call(self):
        name, disk = self.first_call_sees(
            lambda: self.box.fault(self.fault_event(), also=lambda d: d.__setitem__("run_marker", "f1")))
        self.assertEqual(disk.get("run_marker"), "f1", f"run update not saved before {name}")
        self.assertEqual([i["key"] for i in disk["outbox"]], ["event:fault:SA000001N:f1"])

    def test_a_restart_during_the_settings_read_loses_nothing(self):
        def die(name):
            raise Crash(name)
        self.hub.on_call = die
        with self.assertRaises(Crash):
            self.box.finish(fin(at=self.clock.t), also=lambda d: d.__setitem__("run_marker", "c1"))
        self.hub.on_call = None
        self.store = Store(self.store.path)
        self.box = self.outbox(self.store)
        self.assertEqual(self.store.data.get("run_marker"), "c1")
        self.tick_until(self.clock.t + 120)
        self.assertEqual([k for _, _, k, _ in self.hub.phones], ["done:SA000001N:c1"])
        self.assertEqual(len(self.hub.spoken), 1)
        self.assertEqual(len(self.hub.popups), 1)
        self.assertEqual(self.store.data["outbox"], [])
        self.assertEqual(self.box.finish(fin(at=self.clock.t)), [], "the same finish isn't planned twice")
        self.tick_until(self.clock.t + 120)
        self.assertEqual((len(self.hub.phones), len(self.hub.spoken), len(self.hub.popups)), (1, 1, 1))


class PopupDedupeTests(Base):
    """Review r8 item 2: only pop-ups newly saved by this event, and due, are shown at once."""

    def setUp(self):
        super().setUp()
        self.hub.settings["announce"] = False
        self.hub.settings["phone_alerts"] = []

    def test_a_key_already_sent_is_not_shown_again(self):
        self.store.commit(lambda d: d["sent"].append("popup:done:SA000001N:c1"))
        self.finish()
        self.tick_until(self.clock.t + 60)
        self.assertEqual(self.hub.popups, [])

    def test_a_pending_key_not_yet_due_waits_for_its_retry(self):
        now = self.clock.t
        row = {"key": "popup:done:SA000001N:c1", "delivery": "popup", "type": "done", "serial": "SA000001N",
               "binding_gen": 3, "finished_at": now, "erd_time": "2026-12-21T21:16:17.000Z",
               "account": self.acct, "created_at": now, "attempts": 1, "next_at": now + ob.POPUP_RETRY_S,
               "state": "pending"}
        self.store.commit(lambda d: d["outbox"].append(row))
        self.finish()
        self.assertEqual(self.hub.popups, [], "not before its retry is due")
        self.tick_until(now + ob.POPUP_RETRY_S + 1)
        self.assertEqual(len(self.hub.popups), 1)
        self.tick_until(self.clock.t + 60)
        self.assertEqual(len(self.hub.popups), 1)


class PopupOutcomeTests(Base):
    """Review r8 item 3: retry only when the hub is known not to have the pop-up."""

    def test_hub_accepted_reply_lost_is_one_alert_no_retry(self):
        self.hub.settings["announce"] = False
        self.hub.popup_lost = 1
        self.finish()
        self.tick_until(self.clock.t + ob.POPUP_LATE_S + 60, step=15)
        self.assertEqual(len(self.hub.popups), 1)
        self.assertNotIn("popup:done:SA000001N:c1", [i["key"] for i in self.store.data["outbox"]])
        self.assertIn("popup:done:SA000001N:c1", self.store.data["sent"])

    def test_known_not_delivered_is_retried(self):
        self.hub.settings["announce"] = False
        self.hub.popup_fail = 2
        self.finish()
        self.assertEqual(self.hub.popups, [])
        self.tick_until(self.clock.t + 2 * ob.POPUP_RETRY_S + 2)
        self.assertEqual(len(self.hub.popups), 1)

    def call_real_popup(self, exc):
        from unittest import mock
        from bdh_sdk import rpc
        calls = []

        class Client:
            def call(self, op, payload=None, *, timeout=None, deadline=None):
                calls.append((op, payload, deadline))
                if exc is not None:
                    raise exc

        with mock.patch.object(rpc, "client", lambda: Client()):
            try:
                ob.Hub().popup(key="done:SA000001N:t", title="Laundry done", body="b", message="m", tone="",
                               ttl=15, sound=None, wake=True, admins_only=False)
                outcome = "shown"
            except ob.NotDelivered:
                outcome = "retry"
        (op, payload, deadline), = calls
        self.assertEqual(op, "alerts.push")
        self.assertEqual((payload["app"], payload["key"]), (ob.APP, "done:SA000001N:t"))
        self.assertIsNotNone(deadline)
        return outcome

    def test_real_hub_popup_classifies_broker_errors(self):
        from bdh_sdk.rpc import BrokerError
        cases = [
            (None, "shown"),
            (BrokerError("timed out", "timeout", maybe_sent=True), "shown"),          # sent, reply lost
            (BrokerError("bad reply", "error", status=200, maybe_sent=True), "shown"),
            (BrokerError("bad gateway", "unavailable", status=502, maybe_sent=True), "shown"),
            (BrokerError("busy", "unavailable", status=503, maybe_sent=True), "retry"),
            (BrokerError("refused", "unavailable", maybe_sent=False), "retry"),        # never connected
            (BrokerError("no", "forbidden", status=403, maybe_sent=False), "retry"),   # a readable no
            (BrokerError("bdh_sdk.rpc is not installed", "not_installed"), "retry"),
        ]
        for exc, want in cases:
            with self.subTest(exc=exc and (exc.code, exc.status, exc.maybe_sent)):
                self.assertEqual(self.call_real_popup(exc), want)


class StrictDispatchTests(Base):
    """Review r8 item 4: at send time, preferences are read fresh; unreadable holds, off drops."""

    def test_settings_unreadable_while_delivery_works_holds(self):
        self.hub.settings["announce"] = False
        self.hub.settings_down = True
        self.finish()                              # planned from the SDK's (cached) answer
        self.assertEqual(self.hub.popups, [], "no pop-up yet")
        self.tick_until(self.clock.t + 120)
        self.assertEqual(self.hub.popups, [])
        self.assertEqual(self.hub.phones, [])
        self.assertEqual(sorted(i["delivery"] for i in self.store.data["outbox"]), ["phone", "popup"])
        self.hub.settings_down = False
        self.tick_until(self.clock.t + 20)
        self.assertEqual(len(self.hub.popups), 1)
        self.assertEqual(len(self.hub.phones), 1)
        self.assertEqual(self.store.data["outbox"], [])

    def test_settings_down_at_finish_then_back_shows_at_once(self):
        self.hub.settings["announce"] = False
        self.hub.settings["phone_alerts"] = []
        self.hub.settings_down = True
        self.finish()
        self.assertEqual(self.hub.popups, [], "no pop-up yet")
        self.hub.settings_down = False
        self.tick_until(self.clock.t + ob.POPUP_RETRY_S + 1)
        self.assertEqual(len(self.hub.popups), 1)

    def test_held_until_late_then_dropped(self):
        self.hub.settings["announce"] = False
        self.hub.settings["phone_alerts"] = []
        self.hub.settings_down = True
        self.finish()
        self.tick_until(self.clock.t + ob.POPUP_LATE_S + 30, step=15)
        self.hub.settings_down = False
        self.tick_until(self.clock.t + 30)
        self.assertEqual(self.hub.popups, [])
        self.assertEqual(self.store.data["outbox"], [])

    def test_spoken_waits_for_a_fresh_read(self):
        self.hub.settings["phone_alerts"] = []
        self.hub.settings["show_on_screens"] = False
        self.finish()
        self.hub.settings_down = True
        self.tick_until(self.clock.t + 90)
        self.assertEqual(self.hub.spoken, [])
        self.hub.settings_down = False
        self.hub.settings["volume"] = 70           # what is said follows the value read now
        self.tick_until(self.clock.t + 20)
        (_, speakers, volume), = self.hub.spoken
        self.assertEqual((speakers, volume), (("sonos:1",), 70))

    def test_a_popup_turned_off_meanwhile_is_dropped(self):
        self.hub.settings["announce"] = False
        self.hub.settings["phone_alerts"] = []
        self.hub.settings_down = True
        self.finish()
        self.hub.settings["show_on_screens"] = False
        self.hub.settings_down = False
        self.tick_until(self.clock.t + 20)
        self.assertEqual(self.hub.popups, [])
        self.assertEqual(self.store.data["outbox"], [])


class PopupInFlightTests(Base):
    """Review r9: in_flight on disk before the call; age re-checked right before it; retry from failure."""

    def setUp(self):
        super().setUp()
        self.hub.settings["announce"] = False
        self.hub.settings["phone_alerts"] = []

    def test_crash_after_the_hub_took_it_is_not_sent_again(self):
        self.hub.popup_crash = 1
        with self.assertRaises(Crash):
            self.finish()
        self.assertEqual(len(self.hub.popups), 1)
        (row,) = Store(self.store.path).data["outbox"]
        self.assertEqual(row["state"], "in_flight", "marked before the call")
        self.store = Store(self.store.path)        # restart
        self.box = self.outbox(self.store)
        self.tick_until(self.clock.t + ob.POPUP_LATE_S + 60, step=15)
        self.assertEqual(len(self.hub.popups), 1, "no second push")
        self.assertEqual(self.store.data["outbox"], [])
        self.assertIn("popup:done:SA000001N:c1", self.store.data["sent"])

    def test_known_not_delivered_goes_back_to_pending(self):
        self.hub.popup_fail = 1
        self.finish()
        (row,) = self.store.data["outbox"]
        self.assertEqual((row["state"], row["attempts"]), ("pending", 1))

    def test_expiry_during_a_successful_preference_read_drops_it(self):
        start = self.clock.t
        f = fin(at=start - ob.POPUP_LATE_S + 5)

        def slow(name):
            if name == "setting_strict":
                self.clock.t += 10                 # the read succeeds, but takes 10 s
        self.hub.on_call = slow
        self.box.finish(f)
        self.hub.on_call = None
        self.assertEqual(self.hub.popups, [], "expired before the call: not sent")
        self.assertEqual(self.store.data["outbox"], [])
        self.assertNotIn("popup:done:SA000001N:c1", self.store.data["sent"])

    def test_retry_counts_from_the_failure(self):
        self.hub.popup_fail = 1

        def slow(name):
            if name == "popup":
                self.clock.t += 8                  # the refused call took 8 s
        self.hub.on_call = slow
        self.finish()
        self.hub.on_call = None
        (row,) = self.store.data["outbox"]
        self.assertEqual(row["next_at"], self.clock.t + ob.POPUP_RETRY_S)


class TextTests(unittest.TestCase):
    def test_manifest_values_match(self):
        from smarthq import plugin
        self.assertEqual(texts.DEFAULT_MESSAGE, plugin.DEFAULT_MESSAGE)
        self.assertEqual(texts.MESSAGE_MAX, plugin.MESSAGE_MAX)
        from bdh_sdk import alerts
        self.assertEqual(texts.MAX_TTS_TEXT, alerts.MAX_TTS_TEXT)
        self.assertEqual(texts.MAX_POPUP_MESSAGE, alerts.MAX_MESSAGE)

    def test_banned_words(self):
        import re
        for s in texts.all_strings():
            for w in texts.BANNED:
                self.assertIsNone(re.search(r"\b" + re.escape(w) + r"\b", s, re.I), (w, s))

    def test_machine_names_use_no_kind_word(self):
        """ux.md v5.8 b: the fallback name is "Laundry machine {serial}" for every kind, and passes the ban."""
        import re
        import types
        from smarthq.connector.worker import Worker
        ms = {i: types.SimpleNamespace(serial=f"SA00000{i}N", kind=k, nickname=n)
              for i, (k, n) in enumerate([("washer", ""), ("dryer", ""), ("combo", ""), ("dryer", "Dup"),
                                          ("washer", "dup"), ("washer", "Left one")])}
        names = Worker._names(types.SimpleNamespace(engine=types.SimpleNamespace(machines=ms)))
        self.assertEqual(names["SA000000N"], "Laundry machine SA000000N")
        self.assertEqual(names["SA000003N"], "Laundry machine SA000003N", "a duplicate nickname isn't used")
        self.assertEqual(names["SA000005N"], "Left one")
        for serial, name in names.items():
            if name == "Left one":
                continue
            for w in texts.BANNED:
                self.assertIsNone(re.search(r"\b" + re.escape(w) + r"\b", name, re.I), (w, name))

    def test_times_dont_break(self):
        self.assertNotIn(" ", texts.clock(1_800_000_000))
        self.assertNotIn(" ", texts.time_range(1_800_000_000 - 6000, 1_800_000_000))
        self.assertIn(texts.NBSP, texts.clock(1_800_000_000, tz=False))

    def test_signin_pushes_name_the_home_network(self):
        for r in ("signed_out", "needs_terms", "needs_consent", "mfa_unsupported"):
            self.assertIn(texts.HOME_NETWORK, texts.SIGNIN[r], r)
        self.assertEqual(texts.SIGNIN["bad_credentials"],
                         "GE refused the email or password. Check them in Settings → GE SmartHQ on the hub.")
        self.assertEqual(texts.FAULT_PHONE_TITLE, "Laundry stopped")

    def test_save_lost_push_has_no_sign_in_instruction(self):
        # Lead override of ux.md v5.12: one push on entering save_lost, its own title, nothing to do.
        self.assertEqual(texts.signin_title("save_lost"), "Laundry alerts paused")
        self.assertEqual(texts.signin_body("save_lost"), "The hub couldn't save its SmartHQ sign-in. It keeps "
                                                         "trying and will resume laundry alerts by itself.")
        self.assertNotIn(texts.HOME_NETWORK, texts.SIGNIN["save_lost"])
        self.assertEqual(texts.signin_title("signed_out"), texts.SIGNIN_TITLE)

    def test_message_template(self):
        self.assertEqual(texts.message_text("", "X"), texts.DEFAULT_MESSAGE)
        self.assertEqual(texts.message_text("{machine} {other}", "X"), "X {other}")
        long = "word " * 80
        self.assertLessEqual(len(texts.spoken_done(long, "X")), texts.MAX_TTS_TEXT)
        self.assertFalse(texts.spoken_done(long, "X").endswith(" "))

    def test_batch(self):
        self.assertEqual(texts.batch_spoken(["a", "a", "b"]), ["a b"])
        long = ["x" * 150, "y" * 150]
        self.assertEqual(texts.batch_spoken(long), long)
        self.assertEqual(texts.batch_spoken_groups(["a", "a", "b"]), [("a b", [0, 1, 2])])
        self.assertEqual(texts.batch_spoken_groups(["x" * 150, "y" * 150, "x" * 150]),
                         [("x" * 150, [0, 2]), ("y" * 150, [1])])

    def test_times(self):
        self.assertEqual(texts.duration(59), "1 min")
        self.assertEqual(texts.duration(3600 + 120), "1 h 2 min")
        self.assertIn("finished: ran", texts.done_body("L", None, 1_766_350_000 - 3000, 1_766_350_000))


if __name__ == "__main__":
    unittest.main()
