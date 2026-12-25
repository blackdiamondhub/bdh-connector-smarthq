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
POPUP_RETRY_S = 15                    # a pop-up the hub is known not to have is tried again this often
POPUP_CALL_S = 10                     # one pop-up call, connect to reply
STRICT_READ_S = 5                     # one strict settings read at dispatch
NO_SPEECH_LOG_S = 3600


class Unknown(Exception):
    """A preference the hub couldn't give just now (a strict read failed): the item waits."""


class NotDelivered(Exception):
    """The hub is known not to have the pop-up (nothing left, a 503 or a readable no): retry it."""


class Hub:
    """The SDK calls the outbox makes; tests pass a fake with the same methods."""

    def mine(self):
        from bdh_sdk import appliances as ap
        return ap.mine()

    def setting(self, key, default):
        """May answer from the SDK's cache: used only to decide what to save when an event happens."""
        from bdh_sdk.settings import app_setting
        return app_setting(APP, key, default)

    def setting_strict(self, key, default):
        """The saved value now (no SDK cache, no last-known value); :class:`Unknown` when the hub can't say.
        "Nothing saved" is still the default, which is the hub's answer."""
        from bdh_sdk import settings
        try:
            with settings.strict(deadline=time.monotonic() + STRICT_READ_S):
                return settings.app_setting(APP, key, default)
        except settings.SettingsUnavailable as exc:
            raise Unknown(key) from exc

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
        """Show a pop-up and wait for the hub's answer (not the SDK's fire-and-forget ``alerts.push``, whose
        outcome is lost). Returns when the hub has it or may have it (a timeout after sending, a lost or
        unreadable reply, a 5xx other than 503): never sent twice. Raises :class:`NotDelivered` only when
        the hub is known not to have it: nothing left (no connection), a 503, or a readable refusal."""
        from bdh_sdk import alerts, rpc
        alert = alerts.Alert(app=APP, **kw)
        try:
            rpc.client().call("alerts.push", alert.as_dict(), deadline=time.monotonic() + POPUP_CALL_S)
        except rpc.BrokerError as exc:
            if exc.code == "not_installed" or not exc.maybe_sent or (exc.code == "unavailable"
                                                                      and exc.status == 503):
                raise NotDelivered(exc.code) from None
            log.info("pop-up may have been shown (%s): not sent again", exc.code)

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
        self._settle_in_flight()

    # -- settings ----------------------------------------------------------------------------------------
    # Two kinds of read. When an event happens, what to save follows the hub's value, else the last value it
    # gave (kept in the store), else the default: that never raises, and only runs after the event is saved.
    # When an item is sent, the preference is read again strictly (no SDK cache, no fallback): if the hub
    # can't say, the item waits (until it expires); if it's off, the item is dropped.
    def setting(self, key, default):
        """The value for deciding what to save; never raises."""
        try:
            value = self.hub.setting(key, default)
        except Exception as exc:  # BrokerError (no SDK cache yet), a timeout, an old hub
            seen = self.store.data.get("settings_seen") or {}
            log.info("setting %s unreadable (%s): using the %s value", key, type(exc).__name__,
                     "last-known" if key in seen else "default")
            return seen.get(key, default)
        return self._seen(key, value)

    def strict(self, key, default):
        """The value now, for sending; raises :class:`Unknown` when the hub can't say."""
        try:
            value = self.hub.setting_strict(key, default)
        except Unknown:
            raise
        except Exception as exc:
            raise Unknown(key) from exc
        return self._seen(key, value)

    def _seen(self, key, value):
        try:
            value = json.loads(json.dumps(value))
        except (TypeError, ValueError):
            return value
        # Kept in memory and written with the store's next commit: reading a setting never adds a write.
        with self.store.lock:
            seen = self.store.data.setdefault("settings_seen", {})
            if seen.get(key, _UNSEEN) != value:
                seen[key] = value
        return value

    def phones(self, read=None):
        return set(_list((read or self.setting)("phone_alerts", ["signin"])))

    def speech_on(self, read=None):
        read = read or self.setting
        return _bool(read("announce", True)) and bool(self.speakers(read))

    def speakers(self, read=None):
        return _list((read or self.setting)("speakers", []))

    def screens_on(self, read=None):
        return _bool((read or self.setting)("show_on_screens", True))

    # -- events --------------------------------------------------------------------------------------------
    # An event is saved first, as one "plan" row written with the run update (``also``), before any broker
    # call (review r8 item 1). Then its deliveries are worked out and saved in place of the row; a restart in
    # between finds the row and plans it on the next tick.
    def finish(self, f, *, also=None, popup=True):
        """An armed live finish. Returns the items it was planned into ([] if it was already known)."""
        now = self.wall()
        acct = f.get("account", self.account())
        if acct is None or acct != self.account():
            log.info("finish dropped: observed under other credentials")
            return []
        event = {"key": f"event:done:{f['serial']}:{f['candidate_id']}", "delivery": "plan", "type": "done",
                 "serial": f["serial"], "binding_gen": f["gen"], "candidate_id": f["candidate_id"],
                 "cycle": f.get("cycle"), "started_at": f.get("started_at"), "finished_at": f["finished_at"],
                 "erd_time": f.get("erd_time") or f["finished_at"], "popup": bool(popup), "account": acct,
                 "created_at": now, "attempts": 0, "next_at": now, "state": "pending"}
        return self._save_event(event, also)

    def fault(self, fl, *, also=None, popup=True):
        """A live entry into fault: {serial, gen, fault_id, code, at, erd_time}; saved like a finish."""
        now = self.wall()
        acct = fl.get("account", self.account())
        if acct is None or acct != self.account():
            log.info("fault dropped: observed under other credentials")
            return []
        event = {"key": f"event:fault:{fl['serial']}:{fl['fault_id']}", "delivery": "plan", "type": "fault",
                 "serial": fl["serial"], "binding_gen": fl["gen"], "fault_id": fl["fault_id"], "code": fl["code"],
                 "finished_at": fl["at"], "erd_time": fl.get("erd_time") or fl["at"], "popup": bool(popup),
                 "account": acct, "created_at": now, "attempts": 0, "next_at": now, "state": "pending"}
        return self._save_event(event, also)

    def _save_event(self, event, also):
        if not self._commit([event], also):
            return []                         # already saved or sent: planned once
        with self.lock:
            return self._plan(event, self.wall())

    def _plan(self, event, now):
        """Replace a saved event by its deliveries, then try any new pop-up that is due. Lock held."""
        base = {k: v for k, v in event.items()
                if k not in ("key", "delivery", "popup", "candidate_id", "next_at")}
        if event["type"] == "done":
            ident = f"{event['serial']}:{event['candidate_id']}"
            phone_key, spoken_key, popup_key = f"done:{ident}", f"spoken:done:{ident}", f"popup:done:{ident}"
            spoken_at = event["created_at"] + SPOKEN_WAIT_S
        else:
            ident = f"{event['serial']}:{event['fault_id']}"
            phone_key, spoken_key = f"fault:{ident}", f"spoken:fault:{ident}"
            popup_key = f"popup:fault:{ident}"
            spoken_at = event["created_at"]
        items = []
        if event["type"] in self.phones():
            items.append(dict(base, key=phone_key, delivery="phone", next_at=event["created_at"]))
        if self.speech_on():
            items.append(dict(base, key=spoken_key, delivery="spoken", next_at=spoken_at))
        if event["popup"] and self.screens_on():
            items.append(dict(base, key=popup_key, delivery="popup", next_at=event["created_at"]))

        def planned(d):
            d["outbox"] = [i for i in d["outbox"] if i["key"] != event["key"]]
            self.store.mark_sent(d, event["key"])
        added = self._commit(items, planned)
        # Only rows this plan newly saved, and only when due: never a key already sent or waiting (r8 item 2).
        due = [i for i in added if i["delivery"] == "popup" and i["next_at"] <= now]
        if due:
            refs = self._mine()
            for item in due:
                self._popup_item(item, refs, now)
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
        """Save ``items`` not already pending or sent (with ``also(data)`` in the same write); returns the
        ones newly saved."""
        def mut(d):
            if also is not None:
                also(d)
            have = {i["key"] for i in d["outbox"]} | set(d["sent"])
            added = []
            for it in items:
                if it["key"] not in have:
                    d["outbox"].append(it)
                    have.add(it["key"])
                    added.append(it)
            return added
        return self.store.commit(mut)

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
    # A pop-up row is marked in_flight on disk before the call (like speech is spent): a worker that dies
    # mid-call leaves it in_flight, which the next worker counts as shown (ambiguous = shown, #592), so it is
    # never sent twice. It goes back to pending only when the hub is known not to have it (review r9 item 1).
    def _popup_item(self, item, refs, now):
        """Send a pop-up item, or keep it for the next tick while the hub can't say or is known not to have it."""
        if self._popup_late(item, now):
            return
        fence = self._fence(item, refs)
        if fence == "drop":
            self._remove([item["key"]])
            return
        fault = item["code"] if item["type"] == "fault" else None
        if fence != "hold":
            try:
                speech = self.speech_on(self.strict)
                message = None if fault else self.strict("message", texts.DEFAULT_MESSAGE)
            except Unknown:
                fence = "hold"
        if fence == "hold":
            self._update(item["key"], next_at=self.wall() + POPUP_RETRY_S)
            return
        result = self._popup(item, fence, fault=fault, speech=speech, message=message)
        if result == "retry":
            # Counted from when it failed, not from when the tick began (review r9 item 2).
            self._update(item["key"], state="pending", next_at=self.wall() + POPUP_RETRY_S,
                         attempts=item["attempts"] + 1)
        elif result != "late":
            self._remove([item["key"]], sent=result == "shown")

    def _popup_late(self, item, now):
        if now - item["finished_at"] > POPUP_LATE_S:
            self._remove([item["key"]])
            log.info("pop-up too late: dropped")
            return True
        return False

    def _popup(self, item, name, *, fault, speech, message):
        """'shown' (the hub has it, or may have it: never sent twice), 'retry' (the hub is known not to have
        it), 'drop' (it can't be built) or 'late' (it expired during the reads; already removed)."""
        serial, at, erd_time = item["serial"], item["finished_at"], item["erd_time"]
        quiet, _ = self.hub.quiet()
        night = quiet is not False
        silent = self.hub.silent()
        sound = silent if (speech or night) else None
        if fault:
            title, message, tone = texts.FAULT_POPUP_TITLE, texts.popup_fault(fault, name), "warn"
            key = f"fault:{serial}:{erd_time}"
        else:
            title, tone = texts.DONE_TITLE, ""
            message = texts.popup_done(message, name)
            key = f"done:{serial}:{erd_time}"
        # The reads above can take seconds: check the age again right before the call (review r9 item 2).
        if self._popup_late(item, self.wall()):
            return "late"
        self._update(item["key"], state="in_flight")
        try:
            self.hub.popup(key=str(key), title=title, body=texts.popup_line(name, at, fault=bool(fault)),
                           message=message, tone=tone, ttl=texts.POPUP_TTL_S, sound=sound, wake=not night,
                           admins_only=False)
        except NotDelivered as exc:
            log.info("pop-up not taken (%s): retrying", exc)
            return "retry"
        except (TypeError, ValueError) as exc:
            log.warning("pop-up dropped: %s", type(exc).__name__)
            return "drop"
        except Exception as exc:  # the request may have reached the hub: counted as shown (r8 item 3)
            log.info("pop-up may have been shown (%s): not sent again", type(exc).__name__)
        return "shown"

    def _settle_in_flight(self):
        """At start: a pop-up left in_flight by a worker that died mid-call may have been shown: settle it
        as sent, never send it again."""
        keys = [i["key"] for i in self.store.data["outbox"]
                if i["delivery"] == "popup" and i["state"] == "in_flight"]
        if keys:
            self._remove(keys, sent=True)
            log.info("%d pop-up(s) cut off mid-call by a restart: counted as shown", len(keys))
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
        """'hold', 'drop' or the hub's name for the machine (or '' for sign-in items). Preferences are read
        strictly: while the hub can't give one, the item holds (r8 item 4)."""
        try:
            return self._fence_read(item, refs, self.strict)
        except Unknown as exc:
            log.info("holding %s: setting %s unreadable", item["delivery"], exc)
            return "hold"

    def _fence_read(self, item, refs, read):
        cur = self.account()
        if cur is None:
            return "hold"     # after a restart, until the credentials are read
        if item.get("account") != cur:
            return "drop"
        if item["type"] == "signin":
            if "signin" not in self.phones(read) or not self.signin_current(item["reason"], item["occurrence_id"]):
                return "drop"
            return ""
        if item["delivery"] == "phone" and item["type"] not in self.phones(read):
            return "drop"
        if item["delivery"] == "spoken" and not self.speech_on(read):
            return "drop"
        if item["delivery"] == "popup" and not self.screens_on(read):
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
            # A saved event not yet planned (a restart came between the two writes): plan it now.
            for event in [i for i in due if i["delivery"] == "plan"]:
                self._plan(event, now)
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
            if fence != "hold" and item["type"] == "done":
                try:
                    message = self.strict("message", texts.DEFAULT_MESSAGE)
                except Unknown:
                    fence = "hold"
            if fence == "hold":
                self._update(item["key"], next_at=now + SPOKEN_RETRY[0])
                continue
            live.append(item)
            if item["type"] == "done":
                texts_.append(texts.spoken_done(message, fence))
            else:
                texts_.append(texts.spoken_fault(item["code"], fence))
        if not live:
            return
        try:
            speakers, volume = self.speakers(self.strict), self.strict("volume", 50)
        except Unknown:
            for item in live:
                self._update(item["key"], next_at=now + SPOKEN_RETRY[0])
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
