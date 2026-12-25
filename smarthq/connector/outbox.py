"""Alerts: the durable outbox, the binding fence, pop-ups and night (plan v16.3 §0.5.8, §4.1, §4.4, §4.6).

Phone pushes, spoken announcements and pop-ups go through the outbox in the local store: the event and its
items are committed in one atomic write **before any broker call** (a finish queued while the hub is down is
never lost, §5.3), and whether each one goes out (ticked, speech on, screens on) is checked again when it is
sent, by the fence (a fresh ``mine()``). Settings are read live; while the hub can't answer, the last value
it gave (kept in the store) is used, else the default. A spoken item is spent before it is dispatched
(restored only on ``NotSent``). A pop-up is retried until it reaches the hub or is too late to show.
Everything here blocks (broker calls): the worker runs it on one thread.
"""
import json
import logging
import secrets as _rand
import threading
import time

from . import texts

log = logging.getLogger(__name__)

APP = "smarthq"
PHONE_STEPS = (0, 15, 60, 120)        # then every 5 min
PHONE_EVERY_S = 300
PHONE_EXPIRE_S = 1800
PHONE_MAX = 9
SPOKEN_WAIT_S = 60                    # a spoken "done" waits so a second finish can join
SPOKEN_RETRY = (15, 60)
SPOKEN_EXPIRE_S, SPOKEN_EXPIRE_BATCH_S = 180, 300
POPUP_LATE_S = 1800
POPUP_RETRY_S = 15                    # a pop-up the hub didn't take is tried again this often
NO_SPEECH_LOG_S = 3600


class Hub:
    """The SDK calls the outbox makes; tests pass a fake with the same methods."""

    def mine(self):
        from bdh_sdk import appliances as ap
        return ap.mine()

    def setting(self, key, default):
        from bdh_sdk.settings import app_setting
        return app_setting(APP, key, default)

    def quiet(self):
        """(quiet, enforced): quiet is None when the hub can't say."""
        from bdh_sdk import quiet_hours
        try:
            q = quiet_hours.now()
        except Exception as exc:  # Unavailable, an old hub, a timeout
            log.debug("quiet hours unreadable: %s", type(exc).__name__)
            return None, False
        return bool(q.get("quiet")), q.get("announce_respects_quiet_hours") is True

    def phone(self, title, message, key, priority):
        from bdh_sdk import notify
        return notify.phone(title, message, key=key, priority=priority)

    def announce(self, text, speakers, volume):
        from bdh_sdk import speakers as sp
        try:
            return sp.announce(text, speakers, volume=volume, chime=texts.CHIME, detail=True,
                               respect_quiet_hours=True)
        except sp.NotSent:
            raise NotSent()

    def popup(self, **kw):
        from bdh_sdk import alerts
        alerts.push(alerts.Alert(app=APP, **kw))

    def silent(self):
        from bdh_sdk import alerts
        return alerts.SILENT


def take_push(data, occurrence_id):
    """Clear the account's committed push intent once its outbox item is written (same commit)."""
    acct = data.get("account") or {}
    if (acct.get("push") or {}).get("occurrence_id") == occurrence_id:
        acct["push"] = None


class NotSent(Exception):
    """The announcement never reached the hub."""


_UNSEEN = object()


def _list(v):
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    if isinstance(v, str) and v.strip():
        return [s.strip() for s in v.split(",") if s.strip()]
    return []


def _bool(v):
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on")


class Outbox:
    def __init__(self, store, hub=None, *, wall=time.time, account=lambda: "", signin_current=None,
                 fault_current=None):
        self.store = store
        self.hub = hub or Hub()
        self.wall = wall
        # The durable account fence: the epoch of the signed-in credentials (persisted, new on every
        # credential change, the same across restarts), or None while it isn't known yet (hold).
        self.account = account
        self.signin_current = signin_current or (lambda reason, occ: True)
        self.fault_current = fault_current or (lambda serial, fault_id: True)
        self.lock = threading.Lock()
        self._no_speech_logged = 0

    # -- settings ----------------------------------------------------------------------------------------
    def setting(self, key, default):
        """The hub's value; while the hub can't answer, the last value it gave (kept in the store), else
        ``default``. Never raises, so no event waits on the broker to be saved."""
        try:
            value = self.hub.setting(key, default)
        except Exception as exc:  # BrokerError (no SDK cache yet), a timeout, an old hub
            seen = self.store.data.get("settings_seen") or {}
            log.info("setting %s unreadable (%s): using the %s value", key, type(exc).__name__,
                     "last-known" if key in seen else "default")
            return seen.get(key, default)
        try:
            value = json.loads(json.dumps(value))
        except (TypeError, ValueError):
            return value
        # Kept in memory and written with the store's next commit (every event commits): reading a setting
        # never adds a write of its own.
        with self.store.lock:
            seen = self.store.data.setdefault("settings_seen", {})
            if seen.get(key, _UNSEEN) != value:
                seen[key] = value
        return value

    def phones(self):
        return set(_list(self.setting("phone_alerts", ["signin"])))

    def speech_on(self):
        return _bool(self.setting("announce", True)) and bool(self.speakers())

    def speakers(self):
        return _list(self.setting("speakers", []))

    def screens_on(self):
        return _bool(self.setting("show_on_screens", True))

    # -- events --------------------------------------------------------------------------------------------
    def finish(self, f, *, also=None, popup=True):
        """An armed live finish: commit its items (with ``also(data)``, the run update, in the same write)
        before any broker call, then try the pop-up. What is queued follows the settings as read now (live,
        else last-known, else default); the fence checks them again when each item is sent. Returns the items."""
        now = self.wall()
        acct = f.get("account", self.account())
        if acct is None or acct != self.account():
            log.info("finish dropped: observed under other credentials")
            return []
        base = {"type": "done", "serial": f["serial"], "binding_gen": f["gen"], "cycle": f.get("cycle"),
                "started_at": f.get("started_at"), "finished_at": f["finished_at"], "account": acct,
                "created_at": now, "attempts": 0, "state": "pending"}
        erd_time = f.get("erd_time") or f["finished_at"]
        items = []
        if "done" in self.phones():
            items.append(dict(base, key=f"done:{f['serial']}:{f['candidate_id']}", delivery="phone", next_at=now))
        if self.speech_on():
            items.append(dict(base, key=f"spoken:done:{f['serial']}:{f['candidate_id']}", delivery="spoken",
                              next_at=now + SPOKEN_WAIT_S))
        if popup and self.screens_on():
            items.append(dict(base, key=f"popup:done:{f['serial']}:{f['candidate_id']}", delivery="popup",
                              next_at=now, erd_time=erd_time))
        return self._commit_and_show(items, also)

    def fault(self, fl, *, also=None, popup=True):
        """A live entry into fault: {serial, gen, fault_id, code, at, erd_time}; committed like a finish."""
        now = self.wall()
        acct = fl.get("account", self.account())
        if acct is None or acct != self.account():
            log.info("fault dropped: observed under other credentials")
            return []
        base = {"type": "fault", "serial": fl["serial"], "binding_gen": fl["gen"], "fault_id": fl["fault_id"],
                "code": fl["code"], "finished_at": fl["at"], "account": acct, "created_at": now,
                "attempts": 0, "state": "pending"}
        erd_time = fl.get("erd_time") or fl["at"]
        items = []
        if "fault" in self.phones():
            items.append(dict(base, key=f"fault:{fl['serial']}:{fl['fault_id']}", delivery="phone", next_at=now))
        if self.speech_on():
            items.append(dict(base, key=f"spoken:fault:{fl['serial']}:{fl['fault_id']}", delivery="spoken",
                              next_at=now))
        if popup and self.screens_on():
            items.append(dict(base, key=f"popup:fault:{fl['serial']}:{fl['fault_id']}", delivery="popup",
                              next_at=now, erd_time=erd_time))
        return self._commit_and_show(items, also)

    def _commit_and_show(self, items, also):
        """Commit first (no broker call can lose the event), then try the pop-up now; the tick retries it."""
        self._commit(items, also)
        shown = [i for i in items if i["delivery"] == "popup"]
        if shown:
            with self.lock:
                now = self.wall()
                for item in shown:
                    self._popup_item(item, self._mine(), now)
        return items

    def signin(self, reason, occurrence_id, cred_mac, retry_at=None, at=None):
        """A sign-in problem entered without a tap: one push, if ticked. Never spoken or popped up. The
        account's push intent for it is taken in the same write as the item (review r6 item 2)."""
        if "signin" not in self.phones():
            self.store.commit(lambda d: take_push(d, occurrence_id))
            log.info("signin stopped: %s", reason)
            return []
        now = self.wall()
        created = now if at is None else min(at, now)   # the event's time, kept across a replay (review r7)
        if now - created > PHONE_EXPIRE_S:
            self.store.commit(lambda d: take_push(d, occurrence_id))
            log.info("signin push expired before it was queued: %s", reason)
            return []
        item = {"key": f"signin:{reason}:{cred_mac}:{occurrence_id}", "delivery": "phone", "type": "signin",
                "reason": reason, "occurrence_id": occurrence_id, "retry_at": retry_at, "account": self.account(),
                "created_at": created, "attempts": 0, "next_at": now, "state": "pending"}
        self._commit([item], lambda d: take_push(d, occurrence_id))
        log.info("signin stopped: %s", reason)
        return [item]

    def _commit(self, items, also):
        def mut(d):
            if also is not None:
                also(d)
            have = {i["key"] for i in d["outbox"]} | set(d["sent"])
            for it in items:
                if it["key"] not in have:
                    d["outbox"].append(it)
        self.store.commit(mut)

    # -- invalidation ----------------------------------------------------------------------------------------
    def drop(self, pred, why):
        def mut(d):
            keep = [i for i in d["outbox"] if not pred(i)]
            gone = len(d["outbox"]) - len(keep)
            d["outbox"] = keep
            return gone
        gone = self.store.commit(mut)
        if gone:
            log.info("dropped %d pending alert(s): %s", gone, why)

    def drop_serial(self, serial, why="removed or rebound"):
        self.drop(lambda i: i.get("serial") == serial, why)

    def drop_account(self):
        cur = self.account()
        if cur is None:
            return
        self.drop(lambda i: i.get("account") != cur, "account changed")

    # -- the pop-up ------------------------------------------------------------------------------------------
    def _popup_item(self, item, refs, now):
        """Send a pop-up item, or keep it for the next tick while the hub can't say or take it."""
        if now - item["finished_at"] > POPUP_LATE_S:
            self._remove([item["key"]])
            return
        fence = self._fence(item, refs)
        if fence == "drop":
            self._remove([item["key"]])
            return
        if fence == "hold":
            self._update(item["key"], next_at=now + POPUP_RETRY_S)
            return
        fault = item["code"] if item["type"] == "fault" else None
        if self._popup(item["serial"], item["finished_at"], item["erd_time"], fence, fault=fault,
                       speech=self.speech_on()):
            self._remove([item["key"]], sent=True)
        else:
            self._update(item["key"], next_at=now + POPUP_RETRY_S, attempts=item["attempts"] + 1)

    def _popup(self, serial, at, erd_time, name, *, fault, speech):
        """True once the hub took it."""
        quiet, _ = self.hub.quiet()
        night = quiet is not False
        silent = self.hub.silent()
        sound = silent if (speech or night) else None
        if fault:
            title, message, tone = texts.FAULT_POPUP_TITLE, texts.popup_fault(fault, name), "warn"
            key = f"fault:{serial}:{erd_time}"
        else:
            title, tone = texts.DONE_TITLE, ""
            message = texts.popup_done(self.setting("message", texts.DEFAULT_MESSAGE), name)
            key = f"done:{serial}:{erd_time}"
        try:
            self.hub.popup(key=str(key), title=title, body=texts.popup_line(name, at, fault=bool(fault)),
                           message=message, tone=tone, ttl=texts.POPUP_TTL_S, sound=sound, wake=not night,
                           admins_only=False)
        except Exception as exc:
            log.info("pop-up not shown: %s", type(exc).__name__)
            return False
        return True

    # -- the fence -------------------------------------------------------------------------------------------
    def _mine(self):
        try:
            return self.hub.mine()
        except Exception as exc:
            log.info("mine() failed: %s", type(exc).__name__)
            return None

    @staticmethod
    def _ref(refs, serial, gen):
        if refs is None:
            return None
        for r in refs:
            if r.local_id == serial and r.binding_gen == gen:
                return r
        return None

    def _fence(self, item, refs):
        """'hold', 'drop' or the hub's name for the machine (or '' for sign-in items)."""
        cur = self.account()
        if cur is None:
            return "hold"     # after a restart, until the credentials are read
        if item.get("account") != cur:
            return "drop"
        if item["type"] == "signin":
            if "signin" not in self.phones() or not self.signin_current(item["reason"], item["occurrence_id"]):
                return "drop"
            return ""
        if item["delivery"] == "phone" and item["type"] not in self.phones():
            return "drop"
        if item["delivery"] == "spoken" and not self.speech_on():
            return "drop"
        if item["delivery"] == "popup" and not self.screens_on():
            return "drop"
        if item["serial"] in self.store.data.get("removed", []):
            return "drop"
        if item["type"] == "fault" and not self.fault_current(item["serial"], item["fault_id"]):
            return "drop"
        if refs is None:
            return "hold"
        ref = self._ref(refs, item["serial"], item["binding_gen"])
        if ref is None:
            return "drop"
        return ref.name

    # -- the tick ------------------------------------------------------------------------------------------
    def tick(self):
        with self.lock:
            now = self.wall()
            due = [i for i in self.store.data["outbox"] if i["state"] == "pending" and i["next_at"] <= now]
            if not due:
                self._prune(now)
                return
            refs = self._mine() if any(i["type"] != "signin" for i in due) else []
            for item in [i for i in due if i["delivery"] == "phone"]:
                self._phone(item, refs, now)
            spoken = [i for i in due if i["delivery"] == "spoken"]
            if spoken:
                self._spoken(spoken, refs, now)
            for item in [i for i in due if i["delivery"] == "popup"]:
                self._popup_item(item, refs, now)
            self._prune(now)

    def _update(self, key, **kw):
        def mut(d):
            for i in d["outbox"]:
                if i["key"] == key:
                    i.update(kw)
        self.store.commit(mut)

    def _remove(self, keys, sent=False):
        keys = set(keys)

        def mut(d):
            d["outbox"] = [i for i in d["outbox"] if i["key"] not in keys]
            if sent:
                for k in keys:
                    self.store.mark_sent(d, k)
        self.store.commit(mut)

    def _phone(self, item, refs, now):
        if now - item["created_at"] > PHONE_EXPIRE_S or item["attempts"] >= PHONE_MAX:
            self._remove([item["key"]])
            log.info("phone alert expired")
            return
        fence = self._fence(item, refs)
        if fence == "drop":
            self._remove([item["key"]])
            return
        if fence == "hold":
            self._update(item["key"], next_at=self._phone_next(item, now))
            return
        title, body = self._phone_text(item, fence)
        quiet, _ = self.hub.quiet()
        priority = "low" if quiet is not False else "default"
        attempts = item["attempts"] + 1
        self._update(item["key"], attempts=attempts)
        ok = self.hub.phone(title, body, item["key"], priority)
        if ok:
            self._remove([item["key"]], sent=True)
            return
        nxt = self._phone_next(dict(item, attempts=attempts), now)
        if attempts >= PHONE_MAX or nxt - item["created_at"] > PHONE_EXPIRE_S:
            self._remove([item["key"]])
            log.info("phone alert expired")
        else:
            self._update(item["key"], next_at=nxt)

    @staticmethod
    def _phone_next(item, now):
        n = item["attempts"]
        if n < len(PHONE_STEPS):
            return item["created_at"] + PHONE_STEPS[n] if n else now
        last = item["created_at"] + PHONE_STEPS[-1] + (n - len(PHONE_STEPS) + 1) * PHONE_EVERY_S
        return max(now, last)

    def _phone_text(self, item, name):
        if item["type"] == "done":
            return texts.DONE_TITLE, texts.done_body(name, item.get("cycle"), item.get("started_at"),
                                                      item["finished_at"])
        if item["type"] == "fault":
            return texts.FAULT_PHONE_TITLE, texts.fault_body(name, item["code"])
        return texts.signin_title(item["reason"]), texts.signin_body(item["reason"], item.get("retry_at"), self.wall())

    def _spoken(self, due, refs, now):
        pending = [i for i in self.store.data["outbox"] if i["state"] == "pending" and i["delivery"] == "spoken"]
        batches = []
        done_due = [i for i in due if i["type"] == "done"]
        if done_due:
            first = min(done_due, key=lambda i: i["created_at"])
            batch = [i for i in pending if i["type"] == "done"
                     and i["created_at"] <= first["created_at"] + SPOKEN_WAIT_S
                     and (i in done_due or i["next_at"] > now)]
            batches.append(batch)
        for i in due:
            if i["type"] == "fault":
                batches.append([i])
        for batch in batches:
            self._speak(batch, refs, now)

    def _speak(self, batch, refs, now):
        live, texts_ = [], []
        for item in batch:
            limit = SPOKEN_EXPIRE_BATCH_S if item["type"] == "done" else SPOKEN_EXPIRE_S
            if now - item["created_at"] > limit:
                self._remove([item["key"]])
                continue
            fence = self._fence(item, refs)
            if fence == "drop":
                self._remove([item["key"]])
                continue
            if fence == "hold":
                self._update(item["key"], next_at=now + SPOKEN_RETRY[0])
                continue
            live.append(item)
            if item["type"] == "done":
                texts_.append(texts.spoken_done(self.setting("message", texts.DEFAULT_MESSAGE), fence))
            else:
                texts_.append(texts.spoken_fault(item["code"], fence))
        if not live:
            return
        quiet, enforced = self.hub.quiet()
        if quiet is not False or not enforced:
            if now - self._no_speech_logged > NO_SPEECH_LOG_S:
                self._no_speech_logged = now
                log.info("nothing spoken: night, or the hub can't confirm quiet hours")
            self._remove([i["key"] for i in live])
            return
        keys = [i["key"] for i in live]

        def spend(d):
            for i in d["outbox"]:
                if i["key"] in keys:
                    i["state"] = "spent"
        self.store.commit(spend)  # spent before dispatch: at most once (R3-6)
        speakers, volume = self.speakers(), self.setting("volume", 50)
        # Each announcement settles only its own items: one that was played (or whose reply was lost) is
        # done; one proven not sent goes back for a retry, without repeating the ones already said.
        for text, idx in texts.batch_spoken_groups(texts_):
            mine = [live[i] for i in idx]
            try:
                result = self.hub.announce(text, speakers, volume)
            except NotSent:
                retry = [i for i in mine if i["attempts"] < len(SPOKEN_RETRY)]
                retry_keys = {r["key"]: r for r in retry}

                def restore(d):
                    for i in d["outbox"]:
                        r = retry_keys.get(i["key"])
                        if r is not None:
                            i["state"] = "pending"
                            i["next_at"] = now + SPOKEN_RETRY[r["attempts"]]
                            i["attempts"] = r["attempts"] + 1
                self.store.commit(restore)
                self._remove([i["key"] for i in mine if i["key"] not in retry_keys])
                continue
            except Exception as exc:
                log.info("announcement failed: %s", type(exc).__name__)
                self._remove([i["key"] for i in mine], sent=True)
                continue
            if isinstance(result, dict):
                for spk, status in sorted(result.items()):
                    if status != "played":
                        log.info("speaker %s: %s", spk, status)
            self._remove([i["key"] for i in mine], sent=True)

    def _prune(self, now):
        stale = [i["key"] for i in self.store.data["outbox"] if i["state"] == "spent"
                 and now - i["created_at"] > SPOKEN_EXPIRE_BATCH_S + SPOKEN_WAIT_S]
        if stale:
            self._remove(stale)


def fault_id():
    return _rand.token_hex(8)
