"""Raw GE laundry ERDs → laundry/1 values (plan v16.3 §1.5, §3.1).

Raw values are hex strings; we decode them with our own tables, never the library's converters (they map
unknown states to OFF). Unknown values decode to ``unknown``/``other`` and are logged once.
"""
import logging

log = logging.getLogger(__name__)

MODEL = "0x0001"
SERIAL = "0x0002"
TYPE = "0x0008"
STATE = "0x2000"
SUB_CYCLE = "0x2001"
END_OF_CYCLE = "0x2002"
REMAINING = "0x2007"
CYCLE = "0x200a"
DELAY = "0x2010"
DOOR = "0x2012"
LOCK = "0x2013"
REMOTE = "0x2039"

READ = (MODEL, SERIAL, TYPE, STATE, SUB_CYCLE, END_OF_CYCLE, REMAINING, CYCLE, DELAY, DOOR, LOCK, REMOTE)

KINDS = {"01": "dryer", "02": "washer", "17": "combo"}
KIND_WORDS = {"dryer": "Dryer", "washer": "Washer", "combo": "Washer-dryer"}

STATES = {2: "running", 3: "paused", 4: "finished", 5: "delayed", 6: "delayed", 7: "delayed", 8: "fault",
          0: "off", 1: "standby", 9: "standby", 10: "standby", 128: "standby"}
PHASES = {0: "none", 1: "fill", 2: "wash", 3: "wash", 4: "rinse", 5: "spin", 6: "drain", 7: "spin", 8: "rinse",
          9: "tumble", 10: "other", 128: "dry", 129: "steam", 130: "cool_down", 131: "tumble", 132: "dry",
          133: "tumble"}
FAULT_CODES = {8: "drain_timeout"}

_unknown = set()


def norm_erd(erd):
    """``0x2000`` in lower case with four hex digits, or None."""
    if not isinstance(erd, str):
        return None
    e = erd.strip().lower()
    if e.startswith("0x"):
        e = e[2:]
    if not e or len(e) > 4 or any(c not in "0123456789abcdef" for c in e):
        return None
    return "0x" + e.rjust(4, "0")


def num(raw):
    if not isinstance(raw, str) or not raw or len(raw) > 64:
        return None
    try:
        return int(raw, 16)
    except ValueError:
        return None


def _once(what, value):
    if (what, value) not in _unknown:
        _unknown.add((what, value))
        log.info("unknown %s value %s", what, value)


def state(raw):
    n = num(raw)
    s = STATES.get(n)
    if s is None:
        _once("state", n)
        return "unknown"
    return s


def phase(raw):
    n = num(raw)
    if n is None:
        return None
    p = PHASES.get(n)
    if p is None:
        _once("sub-cycle", n)
        return "other"
    return p


def fault_code(raw):
    """The fault code for a fault state: drain_timeout for 8, laundry_fault for any other GE fault."""
    n = num(raw)
    return FAULT_CODES.get(n, "laundry_fault") if STATES.get(n) == "fault" else None


def kind(raw):
    return KINDS.get((raw or "").upper())


def ascii_erd(raw):
    """A length-prefixed or NUL-padded ASCII ERD (serial, model)."""
    if not isinstance(raw, str) or len(raw) % 2 or len(raw) > 128:
        return ""
    try:
        b = bytes.fromhex(raw)
    except ValueError:
        return ""
    if b and b[0] < 32 and b[0] <= len(b) - 1:
        b = b[1:1 + b[0]]
    s = b.split(b"\x00", 1)[0].decode("ascii", "replace").strip()
    return s if s.isprintable() else ""


def serial(raw):
    s = ascii_erd(raw).upper()
    return s if 6 <= len(s) <= 16 and s.isalnum() else ""


def seconds(raw):
    n = num(raw)
    return None if n is None or n >= 0xFFFF else max(0, n)


def door_open(raw):
    n = num(raw)
    return {0: True, 1: False}.get(n)


def door_locked(raw):
    n = num(raw)
    return None if n is None or n == 255 else bool(n)


def reading(erds):
    """laundry/1 + smarthq.laundry/1 values from ``{erd: raw}`` (every key the contract allows)."""
    st = state(erds.get(STATE))
    delay = erds.get(DELAY)
    delay_min = seconds(delay)
    out = {
        "state": st,
        "kind": kind(erds.get(TYPE)),
        "cycle": None,
        "phase": phase(erds.get(SUB_CYCLE)),
        "remaining_s": seconds(erds.get(REMAINING)),
        "delay_remaining_s": delay_min * 60 if delay_min is not None and st == "delayed" else None,
        "door_open": door_open(erds.get(DOOR)),
        "door_locked": door_locked(erds.get(LOCK)),
        "fault_codes": [fault_code(erds.get(STATE))] if st == "fault" else [],
        "smarthq_raw_state": num(erds.get(STATE)),
        "smarthq_raw_sub_cycle": num(erds.get(SUB_CYCLE)),
        "smarthq_remote_status": None if num(erds.get(REMOTE)) is None else bool(num(erds.get(REMOTE))),
    }
    if out["state"] != "running" and out["state"] != "paused":
        out["remaining_s"] = out["remaining_s"] if out["state"] == "delayed" else None
    return out
