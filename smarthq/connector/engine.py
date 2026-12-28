"""The laundry state machine (plan v16.3 §1.5, §3.3, §4.2, §4.3). Pure: no I/O, injected clocks.

The worker feeds it the ordered queue from the websocket (lists, snapshots, deltas, connection changes)
and the hub's bindings; it answers with actions for the worker to carry out. Candidate runs live only in
memory, on purpose: a restart clears every candidate. A websocket gap (a drop, a recycle, and every proactive
token refresh, which rotates the socket about once an hour) holds them instead (#11): the clock stops and the
machine's first snapshot on the next connection, with the deltas buffered before it, decides. That evidence
is taken in GE's time order: running ↔ paused carries the run on; a finish GE timed after everything seen for
the run sends an armed run's one finish; a stop, a new cycle, an older finish, or a missing time clears it.
No snapshot within HOLD_S: cleared, logged as ``gap_cleared_armed`` (§4.3 fails closed past that).
"""
import datetime
import itertools
import logging
import secrets
import time
from dataclasses import dataclass, field

from . import decode as d

log = logging.getLogger(__name__)

ARM_S = 60.0
HOLD_S = 120.0       # a websocket gap holds runs this long, until the machine's first snapshot after it (#11)
BUFFER_MAX = 64
SNAPSHOT_TIMEOUT_S = 15.0
SOCKET_LIVE_S = 90.0
LIST_FRESH_S = 15 * 60.0
RUNNING_QUIET_S = 10 * 60.0
REMOVED_AFTER_LISTS = 2


def parse_time(value):
    """GE's per-ERD ``time`` (``2026-12-21T21:05:03.000Z`` on deltas, ``12/21/2026 21:05:03`` on snapshots,
    both UTC) as epoch seconds, or None."""
    if not isinstance(value, str) or not value:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%m/%d/%Y %H:%M:%S"):
        try:
            return datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            continue
    return None


@dataclass
class Candidate:
    id: str
    gen: int
    started_at: float | None
    start_known: bool
    run_clock: float = 0.0
    running_since: float | None = None
    armed: bool = False
    phases: list = field(default_factory=list)
    held_at: float | None = None      # set while a websocket gap holds it: no clock, no deltas, snapshot decides
    state_at: float | None = None     # GE's time of the last state change seen for this run
    vendor_at: float | None = None    # GE's newest time on anything seen for this run
    held_state: str = ""              # the state when the gap began
    cycle: object = None              # the cycle ERD when the gap began
    resumed: bool = False             # carried across a gap: live state changes must be newer than what is known


@dataclass
class Machine:
    mac: str
    serial: str = ""
    kind: str | None = None
    nickname: str = ""
    online: bool = False
    list_at: float | None = None
    missing: int = 0
    snap_conn: int | None = None
    pending: tuple | None = None      # (conn, gen, asked_at, serial known when asked)
    buffer: list = field(default_factory=list)
    values: dict = field(default_factory=dict)
    times: dict = field(default_factory=dict)
    state: str = "unknown"
    last_change: float | None = None
    fault: dict | None = None
    gave_up: str = ""                 # "offline" | "unknown": the one report was made; no more until fresh
    reask: bool = False               # the in-flight reply is out of date: discard it, then ask again


class Engine:
    def __init__(self, clock=time.monotonic, wall=time.time, new_id=lambda: secrets.token_hex(8)):
        self.clock, self.wall, self.new_id = clock, wall, new_id
        self.machines = {}       # MAC -> Machine
        self.bindings = {}       # serial -> binding_gen (connected on the hub)
        self.candidates = {}     # serial -> Candidate
        self.conn = None
        self.last_frame = None
        self.last_finished = {}  # serial -> epoch s
        self.removed = set()
        self.missed = 0          # finishes we know we couldn't push (logged and counted for the soak)

    # -- helpers -----------------------------------------------------------------------------------

    def by_serial(self, serial):
        for m in self.machines.values():
            if m.serial == serial:
                return m
        return None

    def _clear(self, serial, why):
        c = self.candidates.pop(serial, None)
        if c is not None:
            log.info("candidate cleared: %s%s", why, " (armed)" if c.armed else "")
            if c.armed and why == "gap":
                log.info("gap_cleared_armed")
                self.missed += 1
        return c

    def _accrue(self, c, now):
        if c.running_since is not None:
            c.run_clock += max(0.0, now - c.running_since)
            c.running_since = now
        if not c.armed and c.run_clock >= ARM_S:
            c.armed = True
            log.info("candidate armed after %.1f s running", c.run_clock)

    def _ask(self, m, out):
        if m.pending is not None and m.pending[0] == self.conn:
            return
        m.pending = (self.conn, self.bindings.get(m.serial), self.clock(), m.serial)
        out.append(("snapshot", m.mac))

    def _reask(self, m, out):
        """A fresh snapshot is needed. The request ID is fixed per machine (``{mac}-allErd``), so while one
        is in flight on this connection a second can't be told apart from it: let the old reply drain, discard
        it, then ask again (one outstanding request per machine, always)."""
        if m.pending is not None and m.pending[0] == self.conn and self.conn is not None:
            m.reask = True
            return
        m.pending, m.reask = None, False
        self._ask(m, out)

    # -- the hub's bindings ------------------------------------------------------------------------

    def set_bindings(self, gens):
        """``{serial: binding_gen}`` from a fresh ``mine()``; a changed or gone binding clears its run, and
        a new one asks for a fresh snapshot (the hub may have turned listening on mid-run)."""
        out = []
        for serial, gen in list(self.bindings.items()):
            if gens.get(serial) != gen:
                self._clear(serial, "binding changed")
        for serial, gen in gens.items():
            if self.bindings.get(serial) != gen:
                m = self.by_serial(serial)
                if m is not None and self.conn is not None:
                    m.snap_conn = None
                    self._reask(m, out)
        self.bindings = dict(gens)
        return out

    # -- the connection ----------------------------------------------------------------------------

    def forget_inventory(self):
        """Another account's machines: drop them all (their runs, faults and snapshots) before this
        account's first machine list is taken (§1.4: inventory is fenced to the account that listed it)."""
        for serial in list(self.candidates):
            self._clear(serial, "account changed")
        self.machines.clear()

    def connected(self, conn):
        out = self.gap(hold=True)
        self.conn, self.last_frame = conn, self.clock()
        return out

    def gap(self, hold=False, why="gap"):
        """The connection is gone. ``hold`` (a websocket drop or refresh rotation, #11): every run is kept,
        its clock stopped, until the machine's first snapshot on the next connection settles it, or until
        HOLD_S passes without one. Otherwise (the client stopped: new credentials or token) every run is
        cleared, as is a held one."""
        now = self.clock()
        for serial in list(self.candidates):
            c = self.candidates[serial]
            if hold and (c.held_at is None or now - c.held_at <= HOLD_S):
                if c.held_at is None:
                    self._accrue(c, now)
                    c.running_since, c.held_at = None, now
                    m = self.by_serial(serial)
                    c.held_state = m.state if m is not None else ""
                    c.cycle = m.values.get(d.CYCLE) if m is not None else None
                    log.info("candidate held across %s%s", why, " (armed)" if c.armed else "")
            else:
                self._clear(serial, "gap")
        for m in self.machines.values():
            m.snap_conn, m.pending, m.buffer, m.reask = None, None, [], False
        self.conn = None
        return []

    def frame(self, conn):
        if conn == self.conn:
            self.last_frame = self.clock()

    # -- vendor messages ---------------------------------------------------------------------------

    def on_list(self, conn, items):
        out = []
        if conn != self.conn:
            return out
        now = self.clock()
        seen = set()
        for it in items or ():
            mac = str(it.get("applianceId") or "").upper()
            if not (len(mac) == 12 and all(c in "0123456789ABCDEF" for c in mac)):
                continue
            seen.add(mac)
            m = self.machines.setdefault(mac, Machine(mac))
            m.nickname = str(it.get("nickname") or "")[:60]
            was = m.online
            m.online = str(it.get("online") or "").upper() == "ONLINE"
            m.list_at, m.missing = now, 0
            if m.serial in self.removed:
                self.removed.discard(m.serial)
            if not m.online:
                if was or m.gave_up != "offline":
                    self._clear(m.serial, "offline")
                    out.append(("report", m.serial))
            elif m.snap_conn != self.conn:
                self._ask(m, out)
        for mac, m in self.machines.items():
            if mac in seen:
                continue
            m.missing += 1
            if m.missing >= REMOVED_AFTER_LISTS and m.serial and m.serial not in self.removed:
                self.removed.add(m.serial)
                self._clear(m.serial, "removed")
                out.append(("removed", m.serial))
        return out

    def on_snapshot(self, conn, mac, items):
        out = []
        m = self.machines.get(str(mac).upper())
        if m is None or conn != self.conn or m.pending is None or m.pending[0] != conn:
            log.info("snapshot discarded: not asked for on this connection")
            return out
        asked_gen, asked_serial = m.pending[1], m.pending[3]
        m.pending = None
        if m.reask:
            m.reask = False
            log.info("snapshot discarded: asked for before a rebind or a lost delta")
            self._ask(m, out)
            return out
        values, times = {}, {}
        for it in items or ():
            erd = d.norm_erd(it.get("erd"))
            if erd in d.READ:
                values[erd], times[erd] = it.get("value"), parse_time(it.get("time"))
        serial = d.serial(values.get(d.SERIAL)) or m.serial
        if serial and asked_serial == serial and asked_gen != self.bindings.get(serial):
            log.info("snapshot discarded: binding changed since it was asked for")
            self._ask(m, out)
            return out
        m.serial, m.kind = serial, d.kind(values.get(d.TYPE)) or m.kind
        m.values, m.times = dict(values), dict(times)   # the merge below must not touch the snapshot's own
        m.state = d.state(values.get(d.STATE))
        m.snap_conn, m.last_change, m.gave_up = conn, self.clock(), ""
        buffered = m.buffer
        for erd, value, at in buffered:  # deltas that arrived before it: display only
            if at is not None and m.times.get(erd) is not None and at > m.times[erd]:
                m.values[erd], m.times[erd] = value, at
        m.buffer = []
        m.state = d.state(m.values.get(d.STATE))
        self._fault_state(m, out, live=False)
        if not serial or m.kind is None:
            return out
        c = self.candidates.get(serial)
        if c is not None and c.held_at is not None:
            if self.clock() - c.held_at > HOLD_S:
                self._clear(serial, "gap")
            else:
                self._settle_held(serial, m, c, values, times, buffered, out)
            c = self.candidates.get(serial)
        if m.state in ("running", "paused"):
            if c is None and serial in self.bindings:
                vend = [t for t in times.values() if t is not None]
                self.candidates[serial] = Candidate(self.new_id(), self.bindings[serial], None, False,
                                                    running_since=self.clock() if m.state == "running" else None,
                                                    state_at=times.get(d.STATE), vendor_at=max(vend, default=None))
        elif c is not None:
            self._clear(serial, "snapshot shows " + m.state)
        out.append(("report", serial))
        return out

    def _settle_held(self, serial, m, c, values, times, buffered, out):
        """The first snapshot after a held gap (#11), with the deltas buffered before it, in GE's time order.
        Only a state change GE timed after the last one this run saw counts. The run carries on through
        running ↔ paused. A finish ends it: one alert if it was armed and the finish is timed after everything
        seen for the run. Anything else (a stop, an unseen change such as off → running, a new cycle, or an
        order that can't be told because a time is missing) clears it with no alert."""
        c.held_at = None
        seen = [(d.state(v), at) for erd, v, at in buffered if erd == d.STATE]
        seen.append((d.state(values.get(d.STATE)), times.get(d.STATE)))
        if c.state_at is None or any(at is None for _, at in seen):
            self._clear(serial, "order unknown after the gap")
            return
        last = c.held_state
        for at, group in itertools.groupby(sorted(seen, key=lambda s: s[1]), key=lambda s: s[1]):
            if at < c.state_at:
                continue                       # known before the gap
            states = {s for s, _ in group}
            if at == c.state_at:
                states.add(last)               # what we already knew at that time
            if len(states) > 1:                # GE gave two states one time: no order, no proof
                self._clear(serial, "states %s at the same time in the gap" % "/".join(sorted(states)))
                return
            state = states.pop()
            if at == c.state_at:
                continue                       # a repeat of what we knew
            if state == "finished" and last in ("running", "paused"):
                self.candidates.pop(serial, None)
                floor = max(t for t in (c.state_at, c.vendor_at, c.started_at if c.start_known else None)
                            if t is not None)
                if at < floor:
                    log.info("finish after the gap is older than the run: nothing sent")
                elif c.armed:
                    log.info("finish seen after the gap")
                    out.append(self._finish_action(serial, c, at, ""))
                else:
                    log.info("finished before the run armed (%.1f s): nothing sent", c.run_clock)
                return
            if state == last:
                # A newer time on the same state: an unseen change (pause/resume, or stop and restart) or
                # GE re-stamping. Carried on (plan §4.3 residual risk); logged so the soak can count it.
                log.info("%s again with a newer GE time after the gap: carrying on", state)
                c.state_at = at
                continue
            if {last, state} == {"running", "paused"}:
                last, c.state_at = state, at
                continue
            self._clear(serial, "%s → %s in the gap" % (last or "?", state))
            return
        if m.state not in ("running", "paused") or m.state != last:
            self._clear(serial, "snapshot shows " + m.state)
            return
        if c.cycle is not None and m.values.get(d.CYCLE) != c.cycle:
            self._clear(serial, "cycle changed in the gap")
            return
        c.running_since = self.clock() if m.state == "running" else None
        c.resumed = True
        log.info("candidate resumed after the gap%s", " (armed)" if c.armed else "")

    def _stale(self, c, new, at, known):
        """A live state change for a run resumed after a gap that GE timed before what is already known for
        the run (a delayed delta): no proof of anything, so it is ignored before it changes the state or
        uses the run up. Same time as the known state but a different state: no order, also ignored."""
        if not c.resumed:
            return False
        if at is None:
            return True
        floor = max((t for t in (c.vendor_at, c.started_at if c.start_known else None) if t is not None),
                    default=None)
        if floor is not None and at < floor:
            return True
        return c.state_at is not None and (at < c.state_at or (at == c.state_at and new != known))

    def on_delta(self, conn, mac, erd, value, erd_time):
        out = []
        m = self.machines.get(str(mac).upper())
        erd = d.norm_erd(erd)
        if m is None or conn != self.conn or erd not in d.READ:
            return out
        at = parse_time(erd_time)
        if m.snap_conn != conn:
            m.buffer.append((erd, value, at))
            if len(m.buffer) > BUFFER_MAX:
                m.buffer = []
                self._reask(m, out)
            return out
        now = self.clock()
        serial = m.serial
        c = self.candidates.get(serial)
        if erd == d.STATE and c is not None and self._stale(c, d.state(value), at, m.state):
            log.info("state %s timed before what the resumed run already knows: ignored", d.state(value))
            return out
        m.values[erd], m.times[erd], m.last_change = value, at, now
        if erd == d.STATE:
            prev, new = m.state, d.state(value)
            m.state = new
            if c is not None:
                self._accrue(c, now)
            if new == "running" and prev != "running":
                if c is not None and prev == "paused":
                    c.running_since = now
                elif serial in self.bindings:
                    if c is not None:
                        self._clear(serial, "new run")
                    self.candidates[serial] = Candidate(self.new_id(), self.bindings[serial],
                                                        at if at is not None else self.wall(), True,
                                                        running_since=now)
            elif new == "paused" and c is not None:
                c.running_since = None
            elif new == "finished" and prev in ("running", "paused") and c is not None:
                self.candidates.pop(serial, None)
                if c.armed:
                    out.append(self._finish_action(serial, c, at if at is not None else self.wall(), erd_time))
                else:
                    log.info("finished before the run armed (%.1f s): nothing sent", c.run_clock)
            elif new not in ("running", "paused") and c is not None:
                self._clear(serial, "state " + new)
            self._fault_state(m, out, live=True, prev=prev, at=at)
        elif erd == d.SUB_CYCLE and c is not None and d.num(value):
            c.phases.append(d.phase(value))
        c = self.candidates.get(serial)
        if c is not None and at is not None:   # what GE has told this run, to order a gap's evidence against
            c.vendor_at = at if c.vendor_at is None else max(c.vendor_at, at)
        if c is not None and erd == d.STATE:
            c.state_at = at
        if serial:
            out.append(("report", serial))
        return out

    def _finish_action(self, serial, c, fin, erd_time):
        self.last_finished[serial] = fin
        return ("finish", {"serial": serial, "gen": c.gen, "candidate_id": c.id,
                           "started_at": c.started_at if c.start_known else None,
                           "finished_at": fin, "erd_time": erd_time or "", "cycle": None,
                           "phases": list(c.phases)})

    def _fault_state(self, m, out, live, prev=None, at=None):
        code = d.fault_code(m.values.get(d.STATE))
        if code and m.fault is None:
            m.fault = {"id": self.new_id(), "code": code}
            if m.serial:
                out.append(("signal", m.serial, code))
                if live and prev != "fault" and m.serial in self.bindings:
                    out.append(("fault", {"serial": m.serial, "gen": self.bindings[m.serial],
                                          "fault_id": m.fault["id"], "code": code,
                                          "at": at if at is not None else self.wall()}))
        elif not code and m.fault is not None:
            m.fault = None
            if m.serial:
                out.append(("signal", m.serial, None))

    # -- timers --------------------------------------------------------------------------------------

    def tick(self):
        """Every few seconds: run clocks, snapshot deadlines and silent running machines."""
        out, now = [], self.clock()
        for serial, c in list(self.candidates.items()):
            if c.held_at is not None:
                if now - c.held_at > HOLD_S:
                    self._clear(serial, "gap")   # no snapshot in time: fail closed (gap_cleared_armed)
                continue
            self._accrue(c, now)
        for m in self.machines.values():
            if m.pending is not None and m.pending[0] == self.conn and now - m.pending[2] > SNAPSHOT_TIMEOUT_S:
                if m.state == "running" and not m.gave_up.startswith("unknown") and m.serial:
                    m.gave_up = "unknown"
                    out.append(("unknown", m.serial))
                out.append(("recycle", "snapshot timeout"))
                return out
            if (m.snap_conn == self.conn and self.conn is not None and m.state == "running"
                    and m.last_change is not None and now - m.last_change > RUNNING_QUIET_S):
                self._ask(m, out)
        return out

    # -- what may be reported (§3.3) ---------------------------------------------------------------

    def fresh(self, m):
        now = self.clock()
        return (self.conn is not None and m.snap_conn == self.conn
                and self.last_frame is not None and now - self.last_frame <= SOCKET_LIVE_S
                and m.online and m.list_at is not None and now - m.list_at <= LIST_FRESH_S
                and (m.state != "running" or (m.last_change is not None
                                              and now - m.last_change <= RUNNING_QUIET_S)))

    def reading(self, serial):
        """``("fresh", values)``, ``("offline", values)`` / ``("unknown", values)`` (send once), or None."""
        m = self.by_serial(serial)
        if m is None or serial in self.removed or m.kind is None:
            return None
        if self.fresh(m):
            values = d.reading(m.values)
            values["online"] = True
            c = self.candidates.get(serial)
            values["cycle_started_at"] = c.started_at if c is not None and c.start_known else None
            values["last_finished_at"] = self.last_finished.get(serial)
            return ("fresh", values)
        if m.list_at is not None and not m.online and m.gave_up != "offline":
            m.gave_up = "offline"
            return ("offline", blank(online=False))
        if m.gave_up == "unknown":
            m.gave_up = "unknown_sent"
            return ("unknown", blank(online=True))
        return None


def blank(online):
    return {"online": online, "state": "unknown", "kind": None, "cycle": None, "phase": None,
            "remaining_s": None, "delay_remaining_s": None, "door_open": None, "door_locked": None,
            "cycle_started_at": None, "last_finished_at": None, "fault_codes": []}
