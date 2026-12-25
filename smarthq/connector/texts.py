"""Every word the connector sends anywhere (ux.md v5.7 §1; plan v16.3 §0.5.8, §4.1).

The connector can't import ``smarthq.plugin`` (bdh_sdk.lint keeps the connector package self-contained), so
the two values it shares with the manifest are repeated here; a test checks they match.
"""
import datetime
import logging
import time

log = logging.getLogger(__name__)

DEFAULT_MESSAGE = "The laundry cycle has completed."
MESSAGE_MAX = 150
MAX_TTS_TEXT = 200       # bdh_sdk.alerts.MAX_TTS_TEXT
MAX_POPUP_MESSAGE = 400  # bdh_sdk.alerts.MAX_MESSAGE
POPUP_TTL_S = 15
CHIME = "ding-dong"

DONE_TITLE = "Laundry done"
FAULT_PHONE_TITLE = "Laundry stopped"
FAULT_POPUP_TITLE = "Laundry stopped"
SIGNIN_TITLE = "Can't sign in to SmartHQ"
# The one push on entering save_lost (lead override of ux.md v5.12): no sign-in instruction, since the hub
# recovers by itself; if it can't, the ordinary signed_out push follows.
SAVE_LOST_TITLE = "Laundry alerts paused"
SIGNIN_TITLES = {"save_lost": SAVE_LOST_TITLE}
# The name a machine gets when GE has no unique nickname for it (ux.md v5.8 b): never "washer"/"dryer".
MACHINE_FALLBACK = "Laundry machine {serial}"
HOME_NETWORK = "open Settings → GE SmartHQ on the hub from a phone or computer on the home network (Wi-Fi or VPN)"

FAULT_PHONE = {
    "drain_timeout": "{name} stopped before the end: the water didn't drain. Check the drain hose and filter, "
                     "then restart the cycle.",
    "laundry_fault": "{name} stopped before the end with a fault. Check the machine's display, then restart the "
                     "cycle.",
}
FAULT_SPOKEN = {
    "drain_timeout": "The laundry cycle on {machine} stopped: the water didn't drain.",
    "laundry_fault": "The laundry cycle on {machine} stopped with a fault. Check the machine's display.",
}
# The hub's fault Signal (plan §3.3): fixed fields so the hub can match them exactly.
SIGNAL_TEXT = {
    "drain_timeout": "Stopped before the end: the water didn't drain. Check the drain hose and filter, then "
                     "restart the cycle.",
    "laundry_fault": "Stopped before the end with a fault. Check the machine's display, then restart the cycle.",
}
SIGNAL_GUEST = "The laundry cycle stopped before the end."

SIGNIN = {
    "signed_out": f"The hub is signed out of SmartHQ, so laundry alerts are paused. To sign back in, "
                  f"{HOME_NETWORK}.",
    "bad_credentials": "GE refused the email or password. Check them in Settings → GE SmartHQ on the hub.",
    "needs_terms": "GE wants its updated terms accepted before the hub can read your laundry machines. To "
                   f"accept them, {HOME_NETWORK}.",
    "needs_consent": "GE wants you to allow the hub to use your SmartHQ account before it can read your laundry "
                     f"machines. To allow it, {HOME_NETWORK}.",
    "mfa_unsupported": "SmartHQ asked for a sign-in step the hub can't do, so laundry alerts are paused. To see "
                       f"what to do, {HOME_NETWORK}.",
    "refused": "SmartHQ is refusing sign-ins from the hub for now. The hub tries again by itself at {when}.",
    "save_lost": "The hub couldn't save its SmartHQ sign-in. It keeps trying and will resume laundry alerts by "
                 "itself.",
}

# Cycle labels (ux.md §1.1): deferred past b1, so every cycle uses the "no cycle name" form.
CYCLE_LABELS = {}

_logged = set()


def _once(what):
    if what not in _logged:
        _logged.add(what)
        log.info("%s", what)


def cut(text, limit, what):
    """``text`` cut to ``limit`` characters at the last word boundary (logged once per kind)."""
    if len(text) <= limit:
        return text
    _once(f"{what} cut to {limit} characters")
    head = text[:limit]
    sp = head.rstrip().rfind(" ")
    return (head[:sp] if sp > 0 else head).rstrip()


def message_text(template, machine):
    """The done message for one machine: blank → the default; only ``{machine}`` is replaced."""
    t = (template or "").strip() or DEFAULT_MESSAGE
    return t.replace("{machine}", machine)


def spoken_done(template, machine):
    return cut(message_text(template, machine), MAX_TTS_TEXT, "spoken message")


def popup_done(template, machine):
    return cut(message_text(template, machine), MAX_POPUP_MESSAGE, "pop-up message")


def spoken_fault(code, machine):
    return cut(FAULT_SPOKEN[code].replace("{machine}", machine), MAX_TTS_TEXT, "spoken fault")


def popup_fault(code, machine):
    return cut(FAULT_SPOKEN[code].replace("{machine}", machine), MAX_POPUP_MESSAGE, "pop-up fault")


def batch_spoken_groups(texts):
    """``batch_spoken`` with, for each announcement, the indexes of the input texts it says: so a batch
    split by the TTS limit can retry only the announcements that weren't played."""
    order = {}
    for i, t in enumerate(texts):
        order.setdefault(t, []).append(i)
    uniq = list(order)
    if not uniq:
        return []
    joined = " ".join(uniq)
    if len(joined) <= MAX_TTS_TEXT:
        return [(joined, [i for t in uniq for i in order[t]])]
    return [(t, order[t]) for t in uniq]


def batch_spoken(texts):
    """Texts of one coalesced announcement: identical ones said once, in order; returns a list of
    announcements (one, or more if joining them would pass the TTS limit)."""
    uniq = list(dict.fromkeys(texts))
    joined = " ".join(uniq)
    if len(joined) <= MAX_TTS_TEXT:
        return [joined] if uniq else []
    return uniq


# -- times ---------------------------------------------------------------------------------------------

NBSP = "\u00a0"


def _local(ts):
    return datetime.datetime.fromtimestamp(ts).astimezone()


def _tz(dt):
    return dt.tzname() or ""


def clock(ts, tz=True):
    """``3:32 PM MST`` in the hub's time zone (the runtime sets TZ from BDH_TIME_ZONE)."""
    dt = _local(ts)
    s = f"{dt.hour % 12 or 12}:{dt.minute:02d}{NBSP}{'AM' if dt.hour < 12 else 'PM'}"
    z = _tz(dt)
    return f"{s}{NBSP}{z}" if tz and z else s


def duration(seconds):
    m = max(1, int(round(seconds / 60.0)))
    h, m = divmod(m, 60)
    if h and m:
        return f"{h} h {m} min"
    return f"{h} h" if h else f"{m} min"


def time_range(start, end):
    """``1:50–3:32 PM MST`` (no-break spaces, so a line never breaks inside it); both halves get AM/PM when
    they differ."""
    a, b = _local(start), _local(end)
    if (a.hour < 12) == (b.hour < 12) and a.date() == b.date():
        return f"{a.hour % 12 or 12}:{a.minute:02d}–{clock(end)}"
    return f"{clock(start, tz=False)}–{clock(end)}"


def when(ts, now=None):
    """``{when}``: the clock, or ``tomorrow at {clock}`` after midnight."""
    now = time.time() if now is None else now
    if _local(ts).date() != _local(now).date():
        return f"tomorrow at {clock(ts)}"
    return clock(ts)


# -- phone bodies -------------------------------------------------------------------------------------

def done_body(name, cycle, started_at, finished_at):
    label = CYCLE_LABELS.get(cycle) if cycle else None
    if started_at is None:
        return (f"{name} finished a {label} cycle at {clock(finished_at)}." if label
                else f"{name} finished at {clock(finished_at)}.")
    dur, rng = duration(finished_at - started_at), time_range(started_at, finished_at)
    return (f"{name} finished a {label} cycle: ran {dur}, {rng}." if label
            else f"{name} finished: ran {dur}, {rng}.")


def fault_body(name, code):
    return FAULT_PHONE[code].replace("{name}", name)


def signin_title(reason):
    return SIGNIN_TITLES.get(reason, SIGNIN_TITLE)


def signin_body(reason, retry_at=None, now=None):
    body = SIGNIN[reason]
    if "{when}" in body:
        body = body.replace("{when}", when(retry_at or time.time(), now))
    return body


def popup_line(name, finished_at, fault=False):
    return f"{name} · {'stopped' if fault else 'finished'} at {clock(finished_at)}"


BANNED = ("owner", "dashboard", "bound", "binding", "supervisor", "container", "token", "session", "log in",
          "mfa", "verification", "washer", "dryer")


def all_strings():
    """Every fixed user-facing string, for the word-ban test."""
    out = [DEFAULT_MESSAGE, DONE_TITLE, FAULT_PHONE_TITLE, FAULT_POPUP_TITLE, SIGNIN_TITLE, SAVE_LOST_TITLE,
           SIGNAL_GUEST]
    out += list(FAULT_PHONE.values()) + list(FAULT_SPOKEN.values()) + list(SIGNAL_TEXT.values())
    out += list(SIGNIN.values()) + [machine_name("SA000001N")]
    return out


def machine_name(serial):
    return MACHINE_FALLBACK.replace("{serial}", serial)
