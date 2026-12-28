"""The read-only SmartHQ websocket client (plan v16.3 §1.1, §1.3, §1.5; ported from the M0b probe).

A subclass of gehomesdk 2026.12.0's ``GeWebsocketClient`` that:
- never signs in with the password (both full-login paths raise :class:`Revoked`), and a refused refresh
  token raises :class:`Revoked` instead of falling back to the password;
- hands every rotated refresh token to ``on_token`` at once (the worker writes it to the vault, fenced);
- dials only the reviewed websocket authority, with redirects refused (:class:`NoRedirectConnect`);
- checks every outgoing frame field by field (:func:`check_frame`): ping, subscribe, and two api GETs;
- never asks for features or messages, never sets an ERD or sends a command;
- leaves snapshot requests to the worker (one outstanding per machine, §1.5), so the library's own
  ``async_request_update`` does nothing;
- puts every list, snapshot and ERD delta, tagged with its connection id, on one ordered queue.
"""
import asyncio
import base64
import itertools
import json
import logging
import re

import aiohttp
from gehomesdk.clients import websocket_client as _wsc
from gehomesdk.clients.async_helpers import CancellableAsyncIterator
from gehomesdk.clients.async_login_flows import LOGIN_REQUEST_TIMEOUT
from gehomesdk.clients.const import LOGIN_URL, OAUTH2_CLIENT_ID, OAUTH2_CLIENT_SECRET, OAUTH2_REDIRECT_URI
from gehomesdk.clients.states import GeClientState
from gehomesdk.clients.websocket_client import API_HOST, GeWebsocketClient, WebsocketAsyncIterableAdapter
from gehomesdk.exception import GeAuthFailedError, GeGeneralServerError, GeRequestError
from websockets.asyncio.client import connect
from websockets.exceptions import SecurityError, WebSocketException
from yarl import URL

log = logging.getLogger(__name__)

WS_AUTHORITY = ("wss", "ws-us-west-2.brillion.geappliances.com", 443)  # reviewed in M0b (lead, 13:05 PT)
MAC_RE = re.compile(r"[0-9A-F]{12}")
PROACTIVE_RETRY_S, PROACTIVE_RETRY_MAX_S = 30, 600   # a failed proactive refresh: 30 s doubling to 10 min
_conn_ids = itertools.count(1)


class Revoked(GeAuthFailedError):
    """GE refused the refresh token (401, or 400 ``invalid_grant``), or something asked for a password
    sign-in: the hub is signed out. Only this leads to a password sign-in (§1.4, §1.8.3)."""


class Transient(GeGeneralServerError):
    """A refresh or websocket-credential read that failed for any other reason (429, 5xx, another 4xx, the
    network, a timeout, a reply without a token). Retried with backoff, never treated as a revocation."""

    def __init__(self, msg, retry_after=None):
        super().__init__(msg)
        self.retry_after = retry_after


def _retry_after(value):
    try:
        secs = int(value)
    except (TypeError, ValueError):
        return None
    return max(1, min(secs, 21600))


async def refresh_grant(session, refresh_token):
    """One refresh-token grant (gehomesdk's request), classified (§1.4): the token dict, or Revoked, or
    Transient."""
    post = {"redirect_uri": OAUTH2_REDIRECT_URI, "client_id": OAUTH2_CLIENT_ID,
            "client_secret": OAUTH2_CLIENT_SECRET, "grant_type": "refresh_token", "refresh_token": refresh_token}
    basic = base64.b64encode(f"{OAUTH2_CLIENT_ID}:{OAUTH2_CLIENT_SECRET}".encode("latin1")).decode("ascii")
    try:
        async with session.post(f"{LOGIN_URL}/oauth2/token", data=post, headers={"Authorization": "Basic " + basic},
                                timeout=LOGIN_REQUEST_TIMEOUT) as resp:
            status, ra = resp.status, resp.headers.get("Retry-After")
            try:
                body = await resp.json(content_type=None)
            except (ValueError, aiohttp.ClientError):
                body = None
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
        raise Transient("refresh: " + type(exc).__name__) from None
    if status == 401 or (status == 400 and isinstance(body, dict) and body.get("error") == "invalid_grant"):
        raise Revoked(f"refresh token refused ({status})")
    if status != 200:
        raise Transient(f"refresh failed ({status})", retry_after=_retry_after(ra))
    if not isinstance(body, dict) or not isinstance(body.get("access_token"), str) or not body["access_token"]:
        raise Transient("refresh reply without an access token")
    return body


class FrameRefused(Exception):
    pass


class NoRedirectConnect(connect):
    def process_redirect(self, exc):
        return SecurityError("websocket redirect refused")


def check_frame(msg, known_macs):
    """None if the frame may leave, else why not. Field by field; any extra key refuses."""
    if not isinstance(msg, dict):
        return "not_a_dict"
    kind = msg.get("kind")
    if kind == "websocket#ping":
        return None if msg == {"kind": kind, "id": "keepalive-ping", "action": "ping"} else "ping_fields"
    if kind == "websocket#subscribe":
        if set(msg) != {"kind", "action", "resources"} or msg["action"] != "subscribe":
            return "subscribe_fields"
        res = msg["resources"]
        if res == ["/appliance/*/erd/*"]:
            return None
        if isinstance(res, list) and res and all(
                isinstance(r, str) and (m := re.fullmatch(r"/appliance/([0-9A-F]{12})/erd/\*", r))
                and m.group(1) in known_macs for r in res):
            return None
        return "subscribe_resources"
    if kind == "websocket#api":
        if set(msg) != {"kind", "action", "host", "method", "path", "id"}:
            return "api_fields"
        if msg["action"] != "api" or msg["host"] != API_HOST or msg["method"] != "GET":
            return "api_method_or_host"
        path, mid = msg["path"], msg["id"]
        if path == "/v1/appliance" and mid == "List-appliances":
            return None
        m = re.fullmatch(r"/v1/appliance/([0-9A-F]{12})/erd", path) if isinstance(path, str) else None
        if m and m.group(1) in known_macs and mid == f"{m.group(1)}-allErd":
            return None
        return "api_path"
    return "kind"


def parse(raw, conn):
    """The queue entries (none, or one) for one inbound frame."""
    try:
        msg = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(msg, dict):
        return []
    kind = str(msg.get("kind") or "").lower()
    if kind == "publish#erd":
        it = msg.get("item") if isinstance(msg.get("item"), dict) else {}
        return [("delta", conn, str(it.get("applianceId") or "").upper(), it.get("erd"), it.get("value"),
                 it.get("time"))]
    if kind == "websocket#api" and msg.get("success", True) and msg.get("code", 200) == 200:
        body = msg.get("body") if isinstance(msg.get("body"), dict) else {}
        mid = str(msg.get("id") or "")
        if mid == "List-appliances" and body.get("kind") == "appliance#applianceList":
            return [("list", conn, [i for i in body.get("items") or () if isinstance(i, dict)])]
        if mid.endswith("-allErd") and body.get("kind") == "appliance#erdList":
            return [("snapshot", conn, str(body.get("applianceId") or "").upper(),
                     [i for i in body.get("items") or () if isinstance(i, dict)])]
    return []


class ReadOnlyClient(GeWebsocketClient):
    def __init__(self, *, refresh_token, queue, on_token, ws_authority=WS_AUTHORITY, ssl_context=None,
                 refresh_gate=None, account="", **kw):
        super().__init__("", "", "US", refresh_token=refresh_token, ssl_context=ssl_context,
                         proactive_token_refresh=True, max_retries=None, **kw)
        self.queue, self.on_token = queue, on_token
        self.refresh_gate = refresh_gate    # (access_valid) -> "go" | "reuse" | "blocked" (Account.refresh_gate)
        self.next_refresh_at, self.refresh_step = 0.0, 0
        self.retry_after = None
        self.account = account              # the cred_mac whose token this client holds (inventory fence)
        self.ws_authority = ws_authority
        self.known_macs = set()
        self.conn = None
        self._gap_why = None                # why the socket is being closed on purpose ("refresh", "recycle")
        self.refused = []

    # -- no password sign-in, ever ---------------------------------------------------------------
    async def _async_do_full_login_flow(self):
        raise Revoked("password sign-in is not done by the websocket client")

    async def _async_get_oauth2_token(self):
        raise Revoked("password sign-in is not done by the websocket client")

    async def _async_refresh_oauth2_token(self):
        await self._set_state(GeClientState.AUTHORIZING_OAUTH)
        if not self._session or not self._refresh_token:
            raise Revoked("no refresh token")
        if self.refresh_gate is not None:
            # One rotated token awaiting its vault write at a time (§1.4, lead ruling b): while one is unsaved,
            # a reconnect keeps the in-memory session (no grant, no new rotation); once that access token has
            # expired too, nothing is refreshed until the write lands, and the account shows the error.
            verdict = self.refresh_gate(self.access_valid())
            if verdict == "reuse":
                return
            if verdict == "blocked":
                raise Transient("rotated token not saved and the access token expired")
        # A GE hold (Retry-After, or the proactive backoff) outlives the socket (review r3 item 3): a reconnect
        # inside it reuses the in-memory session, or waits out the rest of it; it never grants early.
        wait = self.next_refresh_at - asyncio.get_running_loop().time()
        if wait > 0:
            if self.access_valid():
                return
            self.retry_after = wait
            raise Transient("refresh held by GE's Retry-After", retry_after=wait)
        try:
            token = await refresh_grant(self._session, self._refresh_token)
        except Transient as exc:
            self.retry_after = exc.retry_after
            if exc.retry_after:
                self.next_refresh_at = asyncio.get_running_loop().time() + exc.retry_after
            raise
        self.next_refresh_at, self.refresh_step = 0.0, 0
        await self._store_oauth_token(token)

    async def _async_get_wss_credentials(self):
        """gehomesdk's read, but a failure here is never a revocation: the refresh token was just accepted."""
        await self._set_state(GeClientState.AUTHORIZING_CLIENT)
        if not self._session or not self._access_token:
            raise Transient("no access token")
        try:
            async with self._session.get(f"{_wsc.API_URL}/v1/websocket",
                                         headers={"Authorization": "Bearer " + self._access_token},
                                         timeout=_wsc.WSS_CREDENTIALS_TIMEOUT) as resp:
                if resp.status != 200:
                    self.retry_after = _retry_after(resp.headers.get("Retry-After"))
                    raise Transient(f"websocket credentials ({resp.status})", retry_after=self.retry_after)
                return await resp.json(content_type=None)
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
            raise Transient("websocket credentials: " + type(exc).__name__) from None

    def _get_retry_delay(self):
        delay = super()._get_retry_delay()
        ra, self.retry_after = self.retry_after, None
        return float(max(delay, ra or 0))

    def access_valid(self):
        """The in-memory access token is there and not past its (library-shortened) expiry."""
        return bool(self._access_token) and not self.is_token_expiring_soon(buffer_seconds=0)

    # -- keepalive and proactive refresh (review round 2, item 2) -----------------------------------
    async def _keep_alive(self, keepalive=_wsc.KEEPALIVE_TIMEOUT):
        """gehomesdk's loop, except a refresh that fails for a transient reason (429, 5xx, the network)
        neither ends the loop nor retries at once: the socket keeps being pinged and the next try waits
        for the backoff and any Retry-After. A rotation that is waiting for its vault write is never
        followed by another one; the socket runs on the in-memory token until it expires (ruling b)."""
        refresh_buffer = max(self._token_refresh_buffer, float(keepalive))
        loop = asyncio.get_running_loop()
        while self.available:
            await asyncio.sleep(keepalive)
            if not self.available:
                return
            if self._proactive_token_refresh and self.is_token_expiring_soon(buffer_seconds=refresh_buffer):
                verdict = self.refresh_gate(self.access_valid()) if self.refresh_gate is not None else "go"
                if verdict == "blocked":
                    # Expired with the rotation unsaved: drop the socket; reconnects refresh nothing until
                    # the write lands.
                    await self._close_socket(quiet=True)
                    return
                if verdict == "go" and loop.time() >= self.next_refresh_at:
                    done = await self._proactive_once()
                    if done:
                        return
            await self._send_ping()

    async def _proactive_once(self):
        """One proactive refresh. True when the socket was closed (rotated, or refused for good)."""
        if self._session is None:
            return False
        try:
            await self.async_refresh_credentials()
        except GeAuthFailedError as err:
            self._last_error = err
            await self._close_socket(quiet=True)
            return True
        except (aiohttp.ClientError, asyncio.TimeoutError, GeGeneralServerError, GeRequestError) as err:
            backoff = min(PROACTIVE_RETRY_S * 2 ** self.refresh_step, PROACTIVE_RETRY_MAX_S)
            self.refresh_step += 1
            wait = max(backoff, getattr(err, "retry_after", None) or 0)
            self.retry_after = None   # spent here; the reconnect wait isn't lengthened by it
            self.next_refresh_at = asyncio.get_running_loop().time() + wait
            log.info("proactive refresh failed (%s); next try in %ds", type(err).__name__, int(wait))
            return False
        self._reconnect_immediately = True
        self._gap_why = "refresh"
        await self._close_socket(quiet=True)
        return True

    async def _proactive_refresh_and_rotate(self):
        await self._proactive_once()

    # -- a rotated refresh token goes to the vault at once ------------------------------------------
    async def _store_oauth_token(self, oauth_token, *, require_refresh_token=False):
        old = self._refresh_token
        await super()._store_oauth_token(oauth_token, require_refresh_token=require_refresh_token)
        if self._refresh_token and self._refresh_token != old:
            await self.on_token(self._refresh_token)

    # -- reads and writes we never make ----------------------------------------------------------
    async def async_request_features(self, appliance):
        return None

    async def async_request_message(self, appliance):
        return None

    async def async_request_update(self, appliance):
        return None  # the worker asks for snapshots itself (one outstanding per machine)

    async def async_set_erd_value(self, *a, **k):
        raise FrameRefused("set_erd")

    async def async_send_command(self, *a, **k):
        raise FrameRefused("send_command")

    async def request_snapshot(self, mac):
        await self._send_api_request("GET", f"/v1/appliance/{mac}/erd", f"{mac}-allErd")

    async def recycle(self):
        """Drop the socket and reconnect straight away (a gap, §4.3)."""
        self._reconnect_immediately = True
        self._gap_why = "recycle"
        await self._close_socket(quiet=True)

    # -- the frame guard ---------------------------------------------------------------------------
    async def _send_dict(self, msg_dict):
        reason = check_frame(msg_dict, self.known_macs)
        if reason is not None:
            self.refused.append(reason)
            log.warning("websocket frame refused: %s", reason)
            raise FrameRefused(reason)
        await super()._send_dict(msg_dict)

    async def _process_message(self, message):
        conn = self.conn
        entries = parse(message, conn)
        for e in entries:
            if e[0] == "list":
                for it in e[2]:
                    mac = str(it.get("applianceId") or "").upper()
                    if MAC_RE.fullmatch(mac):
                        self.known_macs.add(mac)
        self.queue.put_nowait(("frame", conn))
        for e in entries:
            self.queue.put_nowait(e)
        await super()._process_message(message)

    # -- the one dial: the reviewed authority, no redirects ----------------------------------------
    async def _async_run_client(self):
        ep = URL(self.endpoint)
        if (ep.scheme, ep.host, ep.port) != self.ws_authority:
            log.warning("websocket authority refused")
            raise Revoked("websocket authority not allowed")
        try:
            await self._set_state(GeClientState.CONNECTING)
            try:
                ssl_context = await self._async_ensure_ssl_context()
                async with NoRedirectConnect(self.endpoint, ssl=ssl_context) as ws:
                    self._socket = ws
                    self.conn = next(_conn_ids)
                    self.queue.put_nowait(("conn", self.conn, self.account))
                    self._setup_futures()
                    await self._subscribe_all()
                    await self._set_connected()
                    await self._get_appliance_list()
                    async for message in CancellableAsyncIterator(WebsocketAsyncIterableAdapter(ws),
                                                                  self._disconnect_requested):
                        try:
                            await self._process_message(message)
                        except GeRequestError as exc:
                            log.info("websocket request error: %s", getattr(exc, "code", ""))
            except WebSocketException as exc:
                log.info("websocket error: %s", type(exc).__name__)
            except RuntimeError as exc:
                if not isinstance(exc.__cause__, StopAsyncIteration):
                    raise
            except asyncio.CancelledError:
                task = asyncio.current_task()
                if task is not None and task.cancelling():
                    raise
        finally:
            if self.conn is not None:
                why, self._gap_why = self._gap_why or "drop", None
                log.info("websocket closed (%s)", why)   # every gap is logged, a refresh rotation too (#11)
                self.queue.put_nowait(("gap", self.conn, why))
            self.conn = None
            await self._teardown_futures()
            await self._disconnect()
