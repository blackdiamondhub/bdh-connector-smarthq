"""The connector's durable state in ``$BDH_DATA_DIR/smarthq.json`` (plan v16.3 §1.4, §4.2, §4.4).

One JSON document, written atomically (temporary file, fsync, rename, fsync of the directory): a run
update and the outbox items it creates land in the same write, so a crash leaves either both or neither.
Sign-in limits and holds live here too, and each debit is committed before the request it pays for.

Never holds a password, a code or a refresh token: those stay in the hub vault.
"""
import copy
import json
import os
import secrets
import threading
from pathlib import Path

SCHEMA = 1
SENT_KEEP = 200


def _empty():
    return {
        "schema": SCHEMA,
        "salt": secrets.token_hex(16),       # session vault-name salt (HMAC key), not a secret on its own
        "runs": {},                          # serial -> {"candidate": {...}|None, "last_finished_at", "fault"}
        "outbox": [],                        # §4.4 items
        "sent": [],                          # last SENT_KEEP sent keys, oldest first
        "limits": {"sends": [], "codes": [], "passwords": []},  # epoch seconds of each debit
        "holds": {},                         # kind -> epoch seconds (too_many, locked, busy, backoff)
        "backoff_step": 0,
        "account": {},                       # cred_mac, state, occurrence_id, mfa_reason, retry_at ...
        "pending": None,                     # {name, rev, cred_rev, fp, occurrence_id, save_until}
        "removed": [],                       # serials missing from two consecutive vendor lists
        "nicknames": {},                     # serial -> last vendor nickname (registration names)
        "inventory_account": None,           # cred_mac whose machine list the nicknames came from
        "settings_seen": {},                 # alert setting -> the last value the hub gave (used while it can't say)
    }


class Store:
    def __init__(self, path=None):
        base = Path(os.environ.get("BDH_DATA_DIR", "/data"))
        self.path = Path(path) if path else base / "smarthq.json"
        self.lock = threading.RLock()
        self.data = _empty()
        try:
            loaded = json.loads(self.path.read_text())
            if isinstance(loaded, dict) and loaded.get("schema") == SCHEMA:
                for k, v in _empty().items():
                    loaded.setdefault(k, v)
                self.data = loaded
        except (OSError, ValueError):
            pass

    def snapshot(self):
        with self.lock:
            return copy.deepcopy(self.data)

    def commit(self, mutate=None):
        """Apply ``mutate(data)`` and write the whole document atomically; returns its result."""
        with self.lock:
            draft = copy.deepcopy(self.data)
            out = mutate(draft) if mutate is not None else None
            self._write(draft)
            self.data = draft
            return out

    def _write(self, data):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(data, separators=(",", ":"), sort_keys=True).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        try:
            dfd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass

    # -- helpers used inside commit() ---------------------------------------------------------------

    @staticmethod
    def mark_sent(data, key):
        if key not in data["sent"]:
            data["sent"].append(key)
            del data["sent"][:-SENT_KEEP]

    @staticmethod
    def prune(data, window, now, kind):
        data["limits"][kind] = [t for t in data["limits"][kind] if now - t < window]
        return data["limits"][kind]
