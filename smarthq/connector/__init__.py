"""The connector's hub-facing hooks (plan v16.3 §1.7, §1.7.2, §1.8).

``account`` and ``accept`` are named in the manifest (``PluginSpec.account`` / ``account_accept``). The SDK
runtime has already checked the signed admin identity, the action/code pairing and the deadline; these check
the identity again and run the work on the worker's event loop. There is no ``execute``: the connector takes
no commands, so the runtime answers "this connector takes no commands" for any.

Imports here are the standard library and ``bdh_sdk`` only; the worker is imported when a hook runs.
"""
import threading
import time

from bdh_sdk import appliances as ap

ACCOUNT_TIMEOUT_S = 8.0
GRACE_S = 0.5


def _admin(user):
    return (getattr(user, "is_staff", False) is True and isinstance(getattr(user, "uid", None), int)
            and not isinstance(getattr(user, "uid", None), bool) and user.uid > 0)


def _worker():
    from . import worker
    return worker.get().start()


def account(user, cred_rev):
    if not _admin(user) or not isinstance(cred_rev, str):
        raise PermissionError("account needs a signed admin")
    w = _worker()

    async def read():
        return w.account.account_state(cred_rev)
    return w.call(read(), ACCOUNT_TIMEOUT_S)


def accept(challenge, user, cred_rev, deadline_ms, action="accept", code=None):
    if not _admin(user) or not isinstance(cred_rev, str):
        raise PermissionError("accept needs a signed admin")
    if action not in ap.ACCOUNT_ACTIONS or (code is not None) != (action == "mfa_verify"):
        raise ValueError("bad action")
    now_wall, now_mono = time.time(), time.monotonic()
    left = deadline_ms / 1000.0 - now_wall
    if left <= 0:
        return ap.AccountResult("stale")
    w = _worker()
    mono_deadline = now_mono + left
    tap = Tap()
    try:
        return w.call(w.account.accept(challenge, cred_rev, mono_deadline, action, code, tap=tap), left + GRACE_S)
    except TimeoutError:
        # Lead ruling Q3 i: a tap whose request may have left is no_answer (the connector records it and
        # spends its debits; nothing is retried). Only a tap that sent nothing is "error", and it never will.
        return ap.AccountResult("no_answer" if tap.abandon() else "error")


class Tap:
    """Whether a tap's GE request has left, shared by the hook's thread and the worker's loop. The worker
    calls :meth:`dispatch` right before each request; the hook calls :meth:`abandon` when it gives up."""

    def __init__(self):
        self._lock = threading.Lock()
        self.dispatched = self.abandoned = False

    def dispatch(self):
        """True (now dispatched), or False when the hook has already answered: send nothing."""
        with self._lock:
            if self.abandoned:
                return False
            self.dispatched = True
            return True

    def abandon(self):
        """Stop any further request; True when one may already have left."""
        with self._lock:
            self.abandoned = True
            return self.dispatched
