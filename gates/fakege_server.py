"""The §5.3 recorded-mode fake GE: accounts + api + websocket hosts on one TLS :443, plus a plain-HTTP control port.

Built on the connector's own test fake (smarthq.tests.fakege.FakeGE, no MFA), with:
- /v1/websocket answering the pinned authority (wss://ws-us-west-2.brillion.geappliances.com/ws/gate);
- /ws/gate: GE's websocket protocol, answering List-appliances and <MAC>-allErd from the replay's current state
  and publishing the M0b capture's deltas on a clock started by POST /start (scaled by --speed);
- the capture's drop: every open websocket is closed at its scaled time (the connector reconnects and asks again).

Control (127.0.0.1-published only): POST /start, /drop, /expires?s=N, /ws_redirect?n=N,
/callback?mode=recorded|echo|foreign|... (fakege.FakeGE.CALLBACK_MODES; default recorded: GE's real code + expires_in,
no state), /refresh?r=200|400 (queue replies to refresh grants); GET /stats. No real account, no token, no secret: the
fake's own fixed test values only, and none of them is ever printed (stats are counts and host names).

Hub-mode stage (gates/hub_stage.sh) controls:
- POST /signin?mfa=0|1&terms=0|1   what g_authenticate leads to (the chooser, GE's terms page or the callback);
- POST /machine?mac=&serial=&nickname=&online=ONLINE|OFFLINE[&state=00]   add or change one listed machine
  (ERDs cloned from the replay's first machine, with its own serial); POST /machine_remove?mac=;
- POST /set?mac=&erd=&value=   change one ERD and publish the delta on every open socket;
- POST /silence?mac=&on=1|0    leave that machine's snapshot requests unanswered;
- POST /wss?r=503&n=N          queue N replies to /v1/websocket (the vendor outage); /wss?clear=1 empties it;
- POST /ntfy/<topic>           the stack hub's ntfy server: each phone push the hub sends, kept in /stats "ntfy";
- POST /stall_code?on=1        hold the next code grant (/oauth2/token, authorization_code) until
                               /stall_code?release=1, or STALL_MAX_S as a safety (noted "auto", the L1 gate fails).
The fake is imported from the image under test's own package (run_gates.sh copies it out of the image).
"""
import argparse
import asyncio
import collections
import json
import ssl
import time
from urllib.parse import parse_qsl, urlsplit

from aiohttp import WSMsgType, web

from smarthq.tests import fakege

WS_ENDPOINT = "wss://ws-us-west-2.brillion.geappliances.com/ws/gate"


class GateGE(fakege.FakeGE):
    def __init__(self, replay, speed):
        super().__init__()
        self.mfa = False
        self.speed = speed
        self.expires = 3600
        self.ws_redirect = 0
        self.sockets = set()
        self.started = None
        self.stats = collections.Counter()
        self.hosts = collections.Counter()
        self.events = []
        frames = replay["frames"]
        first_list = next(f for f in frames if f["kind"] == "list")
        self.items = first_list["items"]
        self.erds = {}
        for f in frames:
            if f["kind"] == "snapshot" and f["mac"] not in self.erds:
                self.erds[f["mac"]] = {i["erd"]: dict(i) for i in f["items"]}
        self.deltas = [f for f in frames if f["kind"] == "delta"]
        self.drops = list(replay.get("drops") or ())
        self.template = {k: dict(v) for k, v in self.erds[self.items[0]["mac"]].items()}
        self.silenced = set()
        self.ntfy = []
        self.stall_code = None     # an asyncio.Event while the next code grant is to be held

    STALL_MAX_S = 8                # under the connector's 10 s exchange timeout

    def note(self, what):
        self.events.append({"at": round(time.time(), 3), "what": what})

    def redirect(self):
        """Every OAuth callback the fake sends, noted by mode and query key names (never a value), so a gate
        can show which shape a sign-in really got (b3: the recorded state-less 302 on Verify)."""
        loc = super().redirect()
        keys = ",".join(k for k, _ in parse_qsl(urlsplit(loc).query, keep_blank_values=True))
        self.stats["callback_" + self.callback] += 1
        self.note(f"callback {self.callback} keys={keys}")
        return loc

    # Paths whose every request is an event (the sign-in steps a tap or an automatic sign-in sends).
    NOTED = {"/oauth2/terms/accept", "/oauth2/code", "/account/active/security/verify/options",
             "/account/active/security/verify/sendtotp", "/account/active/security/verify/sendtotp/process",
             "/account/active/security/verify/totpcode/process"}

    async def handle(self, request):
        self.hosts[f"{request.host.split(':')[0]} {request.method} {request.path}"] += 1
        if request.path in self.NOTED:
            self.note(f"{request.method} {request.path}")
        if request.path.startswith("/ws/"):
            return await self.ws(request)
        if request.path == "/v1/websocket":
            self.stats["ws_endpoint_reads"] += 1
            r = self.wss.pop(0) if self.wss else 200
            if r != 200:
                self.stats["ws_endpoint_refused"] += 1
                return web.Response(status=r, headers={"Retry-After": "9"}, text="no")
            return web.json_response({"endpoint": WS_ENDPOINT})
        if request.path == "/oauth2/token":
            body = await request.text()
            kind = "refresh_grants" if "grant_type=refresh_token" in body else "code_grants"
            self.stats[kind] += 1
            self.note(kind)
            if kind == "code_grants" and self.stall_code is not None:
                ev, self.stall_code = self.stall_code, None
                self.note("code_grant held")
                try:
                    await asyncio.wait_for(ev.wait(), self.STALL_MAX_S)
                    self.note("code_grant released by control")
                except asyncio.TimeoutError:
                    self.note("code_grant released auto")
        if request.path == "/oauth2/g_authenticate":
            self.stats["password_posts"] += 1
            self.note(f"password_post callback={self.callback}")
        r = await super().handle(request)
        if request.path == "/oauth2/token" and r.status == 200 and self.expires != 3600:
            doc = json.loads(r.body)
            if "expires_in" in doc:
                doc["expires_in"] = self.expires
                r = web.json_response(doc)
        return r

    # -- websocket -------------------------------------------------------

    async def ws(self, request):
        if self.ws_redirect > 0:
            self.ws_redirect -= 1
            self.stats["ws_redirects_sent"] += 1
            self.note("ws_redirect")
            raise web.HTTPFound("wss://evil.example/ws/elsewhere")
        ws = web.WebSocketResponse(heartbeat=None, autoping=True)
        await ws.prepare(request)
        self.stats["ws_connections"] += 1
        self.note(f"ws_open #{self.stats['ws_connections']}")
        self.sockets.add(ws)
        try:
            async for msg in ws:
                if msg.type != WSMsgType.TEXT:
                    continue
                try:
                    req = json.loads(msg.data)
                except ValueError:
                    continue
                await self.answer(ws, req)
        finally:
            self.sockets.discard(ws)
            self.note("ws_closed")
        return ws

    async def answer(self, ws, req):
        kind = req.get("kind")
        if kind == "websocket#ping":
            self.stats["pings"] += 1
            await ws.send_json({"kind": "websocket#pong", "id": req.get("id"), "action": "pong"})
            return
        if kind == "websocket#subscribe":
            self.stats["subscribes"] += 1
            return
        if kind != "websocket#api":
            self.stats["unknown_frames"] += 1
            return
        mid, path = req.get("id"), req.get("path")
        if mid == "List-appliances" and path == "/v1/appliance":
            self.stats["list_requests"] += 1
            items = [{"applianceId": i["mac"], "type": i["type"], "brand": "GE", "nickname": i["nickname"],
                      "online": i["online"]} for i in self.items]
            body = {"kind": "appliance#applianceList", "userId": "GATE", "items": items}
        elif isinstance(mid, str) and mid.endswith("-allErd") and mid[:-7] in self.silenced:
            self.stats["snapshot_silenced"] += 1
            self.note(f"snapshot_silenced {mid[:-7][-2:]}")
            return
        elif isinstance(mid, str) and mid.endswith("-allErd") and mid[:-7] in self.erds:
            self.stats["snapshot_requests"] += 1
            mac = mid[:-7]
            body = {"kind": "appliance#erdList", "applianceId": mac, "userId": "GATE",
                    "items": list(self.erds[mac].values())}
        else:
            self.stats["refused_api"] += 1
            await ws.send_json({"kind": "websocket#api", "id": mid, "success": False, "code": 404, "reason": "no"})
            return
        await ws.send_json({"kind": "websocket#api", "id": mid, "request": req, "success": True, "code": 200,
                            "body": body})

    async def replay(self):
        self.started = time.time()
        self.note(f"replay_start speed={self.speed}")
        timeline = [(f["t"], "delta", f) for f in self.deltas] + [(t, "drop", None) for t in self.drops]
        timeline.sort(key=lambda x: x[0])
        for t, what, f in timeline:
            due = self.started + t / self.speed
            await asyncio.sleep(max(0.0, due - time.time()))
            if what == "drop":
                await self.drop("capture_drop")
                continue
            # GE stamps a delta with the time it happened: publish the capture's deltas with the time they are
            # published now, not the capture's (a 3-day-old finish is rightly too late for a pop-up).
            sent = await self.publish(f["mac"], f["erd"], f["value"])
            self.stats["deltas_published"] += 1
            self.note(f"delta t={t} {f['mac'][-2:]} {f['erd']}={f['value']} to={sent}")
        self.note("replay_done")

    async def publish(self, mac, erd, value):
        now = time.time()
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now % 1 * 1000):03d}Z"
        self.erds[mac][erd] = {"erd": erd, "value": value, "time": stamp}
        msg = {"kind": "publish#erd", "userId": "GATE", "resource": f"/appliance/{mac}/erd/{erd}",
               "item": {"applianceId": mac, "erd": erd, "value": value, "time": stamp}}
        sent = 0
        for ws in list(self.sockets):
            try:
                await ws.send_json(msg)
                sent += 1
            except Exception:  # noqa: BLE001 - a closing socket
                pass
        return sent

    def put_machine(self, mac, serial=None, nickname=None, online=None, state=None):
        item = next((i for i in self.items if i["mac"] == mac), None)
        if item is None:
            item = {"mac": mac, "type": self.items[0]["type"], "nickname": nickname or mac, "online": "ONLINE"}
            self.items.append(item)
            erds = {k: dict(v) for k, v in self.template.items()}
            erds["0x2000"]["value"], erds["0x2001"]["value"] = "00", "00"
            self.erds[mac] = erds
        if nickname is not None:
            item["nickname"] = nickname
        if online is not None:
            item["online"] = online
        if serial is not None:
            raw = serial.encode().hex().upper()
            width = len(self.template["0x0002"]["value"])
            self.erds[mac]["0x0002"]["value"] = (f"{len(serial):02X}" + raw).ljust(width, "0")
        if state is not None:
            self.erds[mac]["0x2000"]["value"] = state
        self.note(f"machine {mac[-2:]} online={item['online']} state={self.erds[mac]['0x2000']['value']}")
        return item

    async def drop(self, why):
        n = 0
        for ws in list(self.sockets):
            await ws.close()
            n += 1
        self.stats["drops"] += 1
        self.note(f"drop {why} closed={n}")
        return n


def control_app(ge):
    app = web.Application()

    async def start(request):
        if ge.started is None:
            asyncio.get_running_loop().create_task(ge.replay())
        return web.json_response({"started": ge.started or time.time(), "speed": ge.speed})

    async def drop(request):
        return web.json_response({"closed": await ge.drop("forced")})

    async def expires(request):
        ge.expires = int(request.query["s"])
        ge.note(f"expires={ge.expires}")
        return web.json_response({"expires": ge.expires})

    async def ws_redirect(request):
        ge.ws_redirect = int(request.query.get("n", "1"))
        return web.json_response({"ws_redirect": ge.ws_redirect})

    async def callback(request):
        mode = request.query["mode"]
        if mode not in ge.CALLBACK_MODES:
            return web.json_response({"error": "unknown mode"}, status=400)
        ge.callback = mode
        ge.note(f"callback={ge.callback}")
        return web.json_response({"callback": ge.callback})

    async def refresh(request):
        r = request.query["r"]
        ge.refresh.append(int(r) if r.isdigit() else r)
        return web.json_response({"queued": len(ge.refresh)})

    async def signin(request):
        q = request.query
        if "mfa" in q:
            ge.mfa = q["mfa"] == "1"
        if "terms" in q:
            ge.terms = q["terms"] == "1"
        ge.note(f"signin mfa={int(ge.mfa)} terms={int(ge.terms)}")
        return web.json_response({"mfa": ge.mfa, "terms": ge.terms})

    async def machine(request):
        q = request.query
        item = ge.put_machine(q["mac"], q.get("serial"), q.get("nickname"), q.get("online"), q.get("state"))
        return web.json_response(item)

    async def machine_remove(request):
        mac = request.query["mac"]
        ge.items = [i for i in ge.items if i["mac"] != mac]
        ge.note(f"machine_removed {mac[-2:]}")
        return web.json_response({"listed": [i["mac"] for i in ge.items]})

    async def set_erd(request):
        q = request.query
        sent = await ge.publish(q["mac"], q["erd"], q["value"])
        ge.stats["deltas_set"] += 1
        ge.note(f"set {q['mac'][-2:]} {q['erd']}={q['value']} to={sent}")
        return web.json_response({"sent": sent})

    async def silence(request):
        mac = request.query["mac"]
        (ge.silenced.add if request.query.get("on", "1") == "1" else ge.silenced.discard)(mac)
        ge.note(f"silence {mac[-2:]}={int(mac in ge.silenced)}")
        return web.json_response({"silenced": sorted(ge.silenced)})

    async def wss(request):
        if request.query.get("clear"):
            ge.wss.clear()
        else:
            ge.wss.extend([int(request.query.get("r", "503"))] * int(request.query.get("n", "1")))
        ge.note(f"wss queued={len(ge.wss)}")
        return web.json_response({"queued": len(ge.wss)})

    async def ntfy(request):
        # The hub's phone-notification sink (hub_stage.sh points the stack hub's ntfy server here): one row per
        # push the hub actually handed to ntfy, with its title, priority and body (the fixed test topic is not
        # kept). Plain HTTP on the control port, which only the host-network hub and the host reach.
        body = (await request.read()).decode("utf-8", "replace")
        row = {"at": round(time.time(), 3), "title": request.headers.get("Title", ""),
               "priority": request.headers.get("Priority", ""), "click": "Click" in request.headers, "body": body}
        ge.ntfy.append(row)
        ge.note(f"ntfy {row['title']}")
        return web.json_response({"id": len(ge.ntfy)})

    async def stall_code(request):
        if request.query.get("on") == "1":
            ge.stall_code = asyncio.Event()
            ge._held = ge.stall_code
            ge.note("stall_code armed")
        elif request.query.get("release") == "1" and getattr(ge, "_held", None) is not None:
            ge._held.set()
            ge._held = None
        return web.json_response({"armed": ge.stall_code is not None})

    async def stats(request):
        return web.json_response({"stats": dict(ge.stats), "hosts": dict(ge.hosts), "open_sockets": len(ge.sockets),
                                  "refresh_queue": list(ge.refresh), "ntfy": ge.ntfy,
                                  "started": ge.started, "speed": ge.speed, "events": ge.events,
                                  "listed": {i["mac"]: i["online"] for i in ge.items},
                                  "state_2000": {m: s.get("0x2000", {}).get("value") for m, s in ge.erds.items()}})

    app.router.add_post("/signin", signin)
    app.router.add_post("/machine", machine)
    app.router.add_post("/machine_remove", machine_remove)
    app.router.add_post("/set", set_erd)
    app.router.add_post("/silence", silence)
    app.router.add_post("/wss", wss)
    app.router.add_post("/start", start)
    app.router.add_post("/drop", drop)
    app.router.add_post("/expires", expires)
    app.router.add_post("/ws_redirect", ws_redirect)
    app.router.add_post("/callback", callback)
    app.router.add_post("/refresh", refresh)
    app.router.add_post("/stall_code", stall_code)
    app.router.add_post("/ntfy/{topic}", ntfy)
    app.router.add_get("/stats", stats)
    return app


async def main(args):
    with open(args.replay) as f:
        ge = GateGE(json.load(f), args.speed)
    sctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    sctx.load_cert_chain(args.cert, args.key)
    tls = web.AppRunner(ge.app)
    await tls.setup()
    await web.TCPSite(tls, "0.0.0.0", 443, ssl_context=sctx).start()
    ctl = web.AppRunner(control_app(ge))
    await ctl.setup()
    await web.TCPSite(ctl, "0.0.0.0", args.control_port).start()
    print(f"fake GE: tls :443, control :{args.control_port}, speed {args.speed}", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--replay", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--speed", type=float, default=1.0)
    p.add_argument("--control-port", type=int, default=8080)
    asyncio.run(main(p.parse_args()))
