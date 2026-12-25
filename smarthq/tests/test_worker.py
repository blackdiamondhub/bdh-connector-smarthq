"""The worker's wiring (plan v16.4 §1.4, §2): machine inventory is fenced to the account whose machine list
produced it (review item 6)."""
import asyncio
import os
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

from bdh_sdk import appliances as real_ap
from smarthq.connector import client as cl
from smarthq.connector import signin as si
from smarthq.connector import texts
from smarthq.connector.store import Store
from smarthq.connector.worker import Worker
from smarthq.tests import fakege as fg
from smarthq.tests.test_engine import item, snap
from smarthq.tests.test_signin import Base as SigninBase

MAC_A, MAC_B = "D828C9000001", "D828C9000002"
SER_A, SER_B = "SA000001N", "SB000002N"
ACCT_A, ACCT_B = "a" * 64, "b" * 64


class FakeAp:
    """The hub's appliance RPCs, recorded."""

    MAX_TITLE = 60
    Signal = real_ap.Signal
    LAUNDRY_FAULT, CHECK = real_ap.LAUNDRY_FAULT, real_ap.CHECK

    def __init__(self):
        self.refs = []
        self.registered, self.reports, self.signals = [], [], []

    def mine(self):
        return list(self.refs)

    def register(self, serial, type_, name, identity, ext):
        self.registered.append((serial, name))
        return SimpleNamespace(status="ok")

    def report(self, key, reading, source=None):
        self.reports.append(key)

    def signal(self, key, sig):
        self.signals.append(key)

    def bind(self, *serials):
        self.refs = [SimpleNamespace(local_id=s, key="k-" + s, binding_gen=1) for s in serials]


class WorkerBase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "smarthq.json"))
        self.ap = FakeAp()
        self.w = Worker(store=self.store, vault=fg.FakeVault(), appliances=self.ap)
        self.w.loop = asyncio.get_running_loop()
        self.w.queue = asyncio.Queue()

    async def asyncTearDown(self):
        self.w.io.shutdown(wait=False)

    async def listed(self, conn, account, mac, serial, nickname=""):
        await self.w.handle(("conn", conn, account))
        await self.w.handle(("list", conn, [item(mac, nickname)]))
        await self.w.handle(("snapshot", conn, mac, snap(serial=serial)))


class InventoryFenceTests(WorkerBase):
    async def test_account_a_to_b(self):
        self.w.account.cred_mac = ACCT_A
        self.ap.bind(SER_A, SER_B)
        await self.w._refresh_bindings()
        await self.listed(1, ACCT_A, MAC_A, SER_A, "Left")
        self.assertEqual(self.w._account_machines(), [SER_A])
        await self.w._register_all()
        self.assertEqual([s for s, _ in self.ap.registered], [SER_A])

        # A Settings save to account B; B's token is in, but its machine list hasn't arrived.
        self.w.account.cred_mac = ACCT_B
        self.assertEqual(self.w._account_machines(), [], "A's machines never go out under B's revision")
        self.ap.registered.clear()
        self.ap.reports.clear()
        await self.w._register_all()
        await self.w._rereport()
        await self.w._report(SER_A)
        self.assertEqual((self.ap.registered, self.ap.reports), ([], []))

        # B's connection opens: A's inventory goes; a late list from A's connection is ignored.
        await self.w.handle(("conn", 2, ACCT_B))
        self.assertEqual(self.w.engine.machines, {})
        self.assertEqual(self.store.data["nicknames"], {})
        await self.w.handle(("list", 1, [item(MAC_A, "Left")]))
        self.assertEqual(self.w.engine.machines, {})

        await self.w.handle(("list", 2, [item(MAC_B, "Right")]))
        await self.w.handle(("snapshot", 2, MAC_B, snap(serial=SER_B)))
        self.assertEqual(self.w._account_machines(), [SER_B])
        self.assertEqual(self.store.data["inventory_account"], ACCT_B)
        await self.w._register_all()
        self.assertEqual([s for s, _ in self.ap.registered], [SER_B])

    async def test_a_switch_mid_registration_stops_the_rest(self):
        # Review round 2, item 6: each registration is awaited; the account can change between them.
        self.w.account.cred_mac = ACCT_A
        self.ap.bind(SER_A, "SC000003N")
        await self.w._refresh_bindings()
        await self.w.handle(("conn", 1, ACCT_A))
        await self.w.handle(("list", 1, [item(MAC_A, "Left"), item("D828C9000003", "Right")]))
        await self.w.handle(("snapshot", 1, MAC_A, snap(serial=SER_A)))
        await self.w.handle(("snapshot", 1, "D828C9000003", snap(serial="SC000003N")))
        self.assertEqual(sorted(self.w._account_machines()), sorted([SER_A, "SC000003N"]))
        entered, release = threading.Event(), threading.Event()
        real = self.ap.register

        def paused(*args):
            if not entered.is_set():
                entered.set()
                release.wait(5)
            return real(*args)
        self.ap.register = paused
        task = asyncio.ensure_future(self.w._register_all())
        await asyncio.to_thread(entered.wait, 5)
        self.w.account.cred_mac = ACCT_B                 # a Settings save to account B lands meanwhile
        release.set()
        await asyncio.wait_for(task, 5)
        self.assertEqual(len(self.ap.registered), 1, "the first was already in flight; nothing after it")

    async def test_a_same_account_registration_is_not_stopped(self):
        self.w.account.cred_mac = ACCT_A
        self.ap.bind(SER_A, "SC000003N")
        await self.w._refresh_bindings()
        await self.w.handle(("conn", 1, ACCT_A))
        await self.w.handle(("list", 1, [item(MAC_A, "Left"), item("D828C9000003", "Right")]))
        await self.w.handle(("snapshot", 1, MAC_A, snap(serial=SER_A)))
        await self.w.handle(("snapshot", 1, "D828C9000003", snap(serial="SC000003N")))
        await self.w.handle(("gap", 1))
        await self.w.handle(("conn", 2, ACCT_A))         # a reconnect, same account
        await self.w._register_all()
        self.assertEqual(sorted(s for s, _ in self.ap.registered), sorted([SER_A, "SC000003N"]))

    async def test_a_list_from_a_previous_accounts_connection_is_ignored(self):
        self.w.account.cred_mac = ACCT_B
        await self.w.handle(("conn", 1, ACCT_A))      # A's client was still connected when B was saved
        await self.w.handle(("list", 1, [item(MAC_A, "Left")]))
        self.assertEqual(self.w.engine.machines, {})
        self.assertEqual(self.w._account_machines(), [])

    async def test_same_account_reconnect_keeps_its_inventory(self):
        self.w.account.cred_mac = ACCT_A
        self.ap.bind(SER_A)
        await self.w._refresh_bindings()
        await self.listed(1, ACCT_A, MAC_A, SER_A, "Left")
        names = dict(self.store.data["nicknames"])
        await self.w.handle(("gap", 1))
        await self.w.handle(("conn", 2, ACCT_A))
        self.assertIn(MAC_A, self.w.engine.machines)
        self.assertEqual(self.w._account_machines(), [SER_A])
        self.assertEqual(self.store.data["nicknames"], names)
        self.assertEqual(self.store.data["inventory_account"], ACCT_A)
        await self.w._register_all()
        self.assertEqual([s for s, _ in self.ap.registered], [SER_A])

    async def test_restart_with_other_credentials_drops_stored_names(self):
        self.store.commit(lambda d: (d.__setitem__("inventory_account", ACCT_A),
                                     d.__setitem__("nicknames", {SER_A: "Left"})))
        w = Worker(store=self.store, vault=fg.FakeVault(), appliances=self.ap)
        w.loop, w.queue = asyncio.get_running_loop(), asyncio.Queue()
        w.account.cred_mac = ACCT_B
        await w.handle(("conn", 1, ACCT_B))
        self.assertEqual(self.store.data["nicknames"], {})
        self.assertIsNone(self.store.data["inventory_account"])
        w.io.shutdown(wait=False)


class SigninCurrentTests(WorkerBase):
    def test_save_lost_and_signed_out_pushes_are_told_apart(self):
        # save_lost is needs_mfa + signed_out + save_failed on the wire: its push is current only while the
        # account is still in it, and the ordinary signed_out push only once it has fallen to signed_out.
        self.store.commit(lambda d: d["account"].update(state="needs_mfa", mfa_reason="signed_out",
                                                        last_error="save_failed", occurrence_id="o1"))
        self.assertTrue(self.w._signin_current("save_lost", "o1"))
        self.assertFalse(self.w._signin_current("signed_out", "o1"))
        self.store.commit(lambda d: d["account"].update(last_error="", occurrence_id="o2"))
        self.assertFalse(self.w._signin_current("save_lost", "o1"))
        self.assertTrue(self.w._signin_current("signed_out", "o2"))
        self.store.commit(lambda d: d["account"].update(state="ok", occurrence_id="o3"))
        self.assertFalse(self.w._signin_current("save_lost", "o3"), "recovered: nothing left to push")


class RestartBase(unittest.IsolatedAsyncioTestCase):
    """Workers restarted on one store file, with the real outbox and a fake hub."""

    async def asyncSetUp(self):
        from smarthq.tests.test_outbox import FakeHub
        self.path = os.path.join(tempfile.mkdtemp(), "smarthq.json")
        self.hub = FakeHub()
        self.hub.settings["announce"] = False
        self.hub.settings["phone_alerts"] = ["done"]
        self.workers = []

    async def asyncTearDown(self):
        for w in self.workers:
            await w.account.close()
            w.io.shutdown(wait=False)

    async def worker(self, vault, start=True, wall=time.time):
        store = Store(self.path)
        # No GE request from these tests: the automatic sign-in is held off.
        store.commit(lambda d: d["holds"].__setitem__("backoff", 4_000_000_000))
        w = Worker(store=store, vault=vault, appliances=FakeAp(), hub=self.hub, wall=wall)
        w.loop, w.queue = asyncio.get_running_loop(), asyncio.Queue()
        self.workers.append(w)
        if start:
            await w.account.start()
        return w

    def finish(self, w):
        f = {"serial": "SA000001N", "gen": 3, "candidate_id": "c1", "started_at": None,
             "finished_at": w.wall(), "erd_time": "x", "cycle": None, "account": w.account.fence()}
        self.hub.phone_ok = False
        w.outbox.finish(f)
        w.outbox.tick()
        self.hub.phone_ok = True
        self.assertEqual(len(w.store.data["outbox"]), 1)
        # the retry is due by the time the worker comes back
        w.store.commit(lambda d: [i.__setitem__("next_at", 0) for i in d["outbox"]])



class RestartFenceTests(RestartBase):
    """Review item 8: the alert fence is durable: a worker restart with the same credentials delivers what
    is pending; one with other credentials drops it; nothing is decided before the credentials are read."""

    async def test_same_credentials_deliver_after_a_restart(self):
        w1 = await self.worker(fg.FakeVault())
        epoch = w1.account.fence()
        self.assertTrue(epoch)
        self.finish(w1)
        w2 = await self.worker(fg.FakeVault(), start=False)
        self.assertIsNone(w2.account.fence(), "unknown until the credentials are read")
        w2.outbox.tick()
        self.assertEqual(len(w2.store.data["outbox"]), 1, "held, not dropped")
        await w2.account.start()
        self.assertEqual(w2.account.fence(), epoch)
        w2.store.commit(lambda d: [i.__setitem__("next_at", 0) for i in d["outbox"]])   # the hold's re-check is due
        w2.outbox.tick()
        self.assertEqual(w2.store.data["outbox"], [])
        self.assertEqual(len([p for p in self.hub.phones if p[0] == "Laundry done"]), 2)

    async def test_other_credentials_drop_after_a_restart(self):
        w1 = await self.worker(fg.FakeVault())
        epoch = w1.account.fence()
        self.finish(w1)
        w2 = await self.worker(fg.FakeVault(password="another-pw"))
        self.assertNotEqual(w2.account.fence(), epoch)
        w2.outbox.tick()
        self.assertEqual(w2.store.data["outbox"], [])
        self.assertEqual(len(self.hub.phones), 1, "only the failed try before the restart")

    async def test_back_to_the_first_credentials_is_a_new_epoch(self):
        w1 = await self.worker(fg.FakeVault())
        epoch = w1.account.fence()
        w2 = await self.worker(fg.FakeVault(password="another-pw"))
        w3 = await self.worker(fg.FakeVault())
        self.assertNotIn(w3.account.fence(), (epoch, w2.account.fence()), "an old generation never matches again")

class PushIntentRestartTests(RestartBase):
    """Review r6 item 2 through the real worker and outbox: a push-implying state committed with its intent,
    then a restart before the outbox write: the next worker queues exactly one item and clears the intent."""

    async def test_a_restart_before_the_outbox_write_queues_one_push(self):
        self.hub.settings["phone_alerts"] = ["signin"]
        w1 = await self.worker(fg.FakeVault())
        mac = w1.account.cred_mac[:12]
        await asyncio.get_running_loop().run_in_executor(w1.io, lambda: None)
        w1.store.commit(lambda d: (d["outbox"].clear(), d["sent"].clear()))   # whatever its start queued
        w1.account.notify = lambda *args, **kw: None     # the process dies before the outbox write
        w1.account._enter("needs_mfa", reason="signed_out")
        occ = w1.store.data["account"]["occurrence_id"]
        self.assertEqual(w1.store.data["account"]["push"]["occurrence_id"], occ)
        self.assertEqual(w1.store.data["outbox"], [])
        for _ in range(2):                               # two restarts: one item, never two
            w = await self.worker(fg.FakeVault())
            await asyncio.get_running_loop().run_in_executor(w.io, lambda: None)   # drain the io queue
            self.assertIsNone(w.store.data["account"].get("push"))
        items = Store(self.path).data["outbox"]
        self.assertEqual([i["key"] for i in items], [f"signin:signed_out:{mac}:{occ}"])
        self.assertEqual(items[0]["account"], w.account.fence())


class PushIntentExpiryTests(RestartBase):
    """Review r7: a replayed intent keeps its event's time, so the 30-minute phone expiry counts from the
    event, not from the restart."""

    async def crashed(self, clock):
        self.hub.settings["phone_alerts"] = ["signin"]
        w1 = await self.worker(fg.FakeVault(), wall=lambda: clock[0])
        await asyncio.get_running_loop().run_in_executor(w1.io, lambda: None)
        w1.store.commit(lambda d: (d["outbox"].clear(), d["sent"].clear()))
        w1.account.notify = lambda *args, **kw: None     # the process dies before the outbox write
        w1.account._enter("needs_mfa", reason="signed_out")
        self.assertEqual(w1.store.data["account"]["push"]["at"], clock[0])
        return w1.store.data["account"]["occurrence_id"]

    async def restart(self, clock):
        w = await self.worker(fg.FakeVault(), wall=lambda: clock[0])
        await asyncio.get_running_loop().run_in_executor(w.io, lambda: None)
        self.assertIsNone(w.store.data["account"].get("push"), "the intent is taken either way")
        return w

    async def test_a_restart_inside_the_window_queues_once_with_the_event_time(self):
        clock = [1_000_000.0]
        await self.crashed(clock)
        clock[0] += 20 * 60                              # back after 20 min
        w = await self.restart(clock)
        await self.restart(clock)
        items = Store(self.path).data["outbox"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["created_at"], 1_000_000.0, "the event's time, not the restart's")
        w.outbox.tick()
        self.assertEqual([p[0] for p in self.hub.phones], [texts.SIGNIN_TITLE], "sent once, inside the window")

    async def test_a_restart_after_expiry_clears_the_intent_without_sending(self):
        clock = [1_000_000.0]
        await self.crashed(clock)
        clock[0] += 2 * 3600                             # back after 2 h
        w = await self.restart(clock)
        self.assertEqual(w.store.data["outbox"], [])
        w.outbox.tick()
        self.assertEqual(self.hub.phones, [])


class ParkedClient(cl.ReadOnlyClient):
    """The real client up to the websocket itself (the fake GE has no socket): credentials, then parked."""

    runs = []

    async def async_run_client(self):
        ParkedClient.runs.append(self.access_valid())
        await asyncio.Event().wait()


class FirstSignInWorkerTests(SigninBase):
    """Review r4 item 1: a tapped sign-in whose token misses its save deadline runs the real worker on the
    access token GE's exchange gave (memory only): it connects, nothing is refreshed and nothing is pushed
    while that access token is good."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        ParkedClient.runs = []
        old = si.SAVE_S, si.ROTATE_RETRY_S
        si.SAVE_S, si.ROTATE_RETRY_S = 0.3, 3600
        self.addCleanup(lambda: (setattr(si, "SAVE_S", old[0]), setattr(si, "ROTATE_RETRY_S", old[1])))
        self.w = Worker(store=self.store, vault=self.vault, appliances=FakeAp(),
                        session_kw=self.srv.session_kw(), client_cls=ParkedClient)
        self.w.loop, self.w.queue = asyncio.get_running_loop(), asyncio.Queue()
        self.w.account.notify = lambda *args, **kw: self.pushes.append(args)

    async def asyncTearDown(self):
        await self.w.stop()
        self.w.io.shutdown(wait=False)
        await super().asyncTearDown()

    def grants(self):
        return [b for p, b in self.fake.bodies if p == "/oauth2/token" and b.get("grant_type") == "refresh_token"]

    async def test_an_unsaved_first_sign_in_runs_on_the_exchanged_access_token(self):
        a = self.w.account
        await a.start()
        self.assertEqual(a.state(), "needs_mfa")
        self.forget_passwords()
        await self.tap(a, "mfa_send")
        self.vault.fail_writes = 10 ** 6                 # the hub can't save the token
        await self.tap(a, "mfa_verify", code=fg.GOOD)
        for _ in range(100):
            if ParkedClient.runs:
                break
            await asyncio.sleep(0.05)
        self.assertEqual(ParkedClient.runs, [True], "the worker's client connected on a valid access token")
        self.assertEqual(a.state(), "ok")
        self.assertEqual(a.account_state("c1").last_error, "save_pending")
        self.assertEqual(len(self.fake.ws_auth), 1)
        self.assertTrue(self.fake.ws_auth[0] == "Bearer AT-SECRET-1", "the exchange's access token, not a new one")
        self.assertEqual(self.grants(), [], "no refresh while the token is unsaved and its access token is good")
        self.assertEqual(self.pushes, [], "no push")
        self.assertFalse(a.unsaved_expired)
        self.assertIsNotNone(self.store.data["pending"])
        # Never persisted: the store holds no access token (the teardown checks every secret too).
        with open(self.store.path, encoding="utf-8") as f:
            self.assertNotIn("access", f.read())

    async def test_the_held_access_token_is_only_for_its_own_refresh_token(self):
        a = self.w.account
        a._hold_access({"access_token": "AT-SECRET-1", "refresh_token": "RT-SECRET-1", "expires_in": 3600})
        self.assertIsNotNone(a.access_for("RT-SECRET-1"))
        self.assertIsNone(a.access_for("RT-SECRET-2"))
        a._hold_access({"refresh_token": "RT-SECRET-1"})
        self.assertIsNone(a.access_for("RT-SECRET-1"))
