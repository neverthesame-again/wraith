"""FastAPI control plane + WebSocket live feed for the command center.

The engine is threaded; each engagement emits onto a shared EventBus. The Hub
subscribes to that bus and fans every event out to connected WebSockets (via
``run_coroutine_threadsafe`` onto the server's event loop) and into a replay
buffer so a late-connecting UI catches up.

FastAPI/uvicorn are optional. If they're absent, ``serve()`` explains how to
install them; the UI still works standalone in simulation mode.
"""
from __future__ import annotations

import asyncio
import os
import threading
from collections import deque

from ..core.config import Config
from ..core.events import ENGAGEMENT_DONE, EventBus
from ..core.models import Intensity, Target
from ..core.orchestrator import Overseer
from ..core.scope import ScopeGuard
from ..tools.registry import inventory

UI_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "..", "ui"))
UI_INDEX = os.path.join(UI_DIR, "index.html")


class Hub:
    def __init__(self, output_dir: str) -> None:
        self.output_dir = output_dir
        self.bus = EventBus()
        self.clients: set = set()
        self.buffer: deque = deque(maxlen=5000)   # {"seq": n, "ev": data}
        self.seq = 0
        self.loop = None
        self.engagements: dict = {}
        self.bus.subscribe(self._capture)

    def events_since(self, cursor: int) -> dict:
        evs = [e["ev"] for e in self.buffer if e["seq"] > cursor]
        return {"cursor": self.seq, "events": evs}

    def _capture(self, ev) -> None:
        data = ev.to_dict()
        self.seq += 1
        self.buffer.append({"seq": self.seq, "ev": data})
        if ev.type == ENGAGEMENT_DONE:
            eid = ev.data.get("id")
            if eid:
                self.engagements.setdefault(eid, {})
                self.engagements[eid].update(
                    status="done", paths=ev.data.get("paths", {}), report=ev.data.get("report"))
        if self.loop is not None:
            try:
                asyncio.run_coroutine_threadsafe(self._broadcast(data), self.loop)
            except Exception:
                pass

    async def _broadcast(self, data) -> None:
        dead = []
        for ws in list(self.clients):
            try:
                await ws.send_json(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    def start_engagement(self, p: dict) -> str:
        scope = ScopeGuard()
        host = Target.parse(p["target"]).host
        patterns = p.get("scope") or [host]
        authorized = bool(p.get("authorize"))
        for pat in patterns:
            scope.register(pat, authorized=authorized, attestation=p.get("attest", ""))
        config = Config(
            output_dir=self.output_dir,
            rps=float(p.get("rps", 4.0)),
            concurrency=int(p.get("concurrency", 6)),
            enable_external_tools=not bool(p.get("no_external", False)),
        )
        intensity = Intensity.parse(p.get("intensity", "safe"))
        ov = Overseer([p["target"]], scope, config, intensity, bus=self.bus)
        self.engagements[ov.id] = {"status": "running", "paths": {}, "report": None}

        def _run():
            try:
                report, paths, _ = ov.run()
                self.engagements[ov.id] = {"status": "done", "paths": paths, "report": report}
            except Exception as exc:  # pragma: no cover
                self.engagements[ov.id] = {"status": "error", "error": str(exc)}

        threading.Thread(target=_run, name=f"engagement-{ov.id}", daemon=True).start()
        return ov.id


def create_app(output_dir: str = "./wraith-out"):
    from fastapi import FastAPI, WebSocket, WebSocketDisconnect
    from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles

    os.makedirs(output_dir, exist_ok=True)
    hub = Hub(output_dir)
    app = FastAPI(title="WRAITH Control Plane")

    vendor_dir = os.path.join(UI_DIR, "vendor")
    if os.path.isdir(vendor_dir):
        app.mount("/vendor", StaticFiles(directory=vendor_dir), name="vendor")

    @app.get("/")
    def index():
        if os.path.exists(UI_INDEX):
            return FileResponse(UI_INDEX)
        return HTMLResponse("<h1>WRAITH</h1><p>UI file not found at ui/index.html</p>")

    @app.get("/api/tools")
    def tools():
        return JSONResponse(inventory())

    @app.get("/api/engagements")
    def engagements():
        return JSONResponse({k: {kk: vv for kk, vv in v.items() if kk != "report"}
                             for k, v in hub.engagements.items()})

    @app.post("/api/engagement")
    async def start(req: dict):
        if not req.get("target"):
            return JSONResponse({"error": "target is required"}, status_code=400)
        eid = hub.start_engagement(req)
        return {"id": eid, "status": "running"}

    @app.get("/api/report/{eid}")
    def report(eid: str):
        e = hub.engagements.get(eid)
        if not e:
            return JSONResponse({"error": "unknown engagement"}, status_code=404)
        return JSONResponse({"status": e.get("status"), "paths": e.get("paths", {}),
                             "report": e.get("report")})

    @app.get("/api/report/{eid}/html")
    def report_html(eid: str):
        e = hub.engagements.get(eid) or {}
        path = (e.get("paths") or {}).get("html")
        if path and os.path.exists(path):
            return FileResponse(path)
        return JSONResponse({"error": "report not ready"}, status_code=404)

    @app.get("/api/events")
    def events(cursor: int = 0):
        # polling fallback for environments where WebSockets don't connect
        return JSONResponse(hub.events_since(cursor))

    @app.websocket("/ws")
    async def ws(websocket: WebSocket):
        await websocket.accept()
        hub.loop = asyncio.get_running_loop()
        hub.clients.add(websocket)
        for item in list(hub.buffer):
            try:
                await websocket.send_json(item["ev"])
            except Exception:
                break
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            hub.clients.discard(websocket)

    app.state.hub = hub
    return app


def serve(host: str = "127.0.0.1", port: int = 8787, output_dir: str = "./wraith-out") -> None:
    try:
        import uvicorn  # noqa
    except Exception:
        print("The API server needs FastAPI + uvicorn:\n"
              "    pip install fastapi uvicorn[standard]\n"
              "You can still open ui/index.html directly (it runs in simulation mode),\n"
              "or use the CLI:  python -m wraith scan <target> --authorize")
        return
    app = create_app(output_dir)
    print(f"WRAITH command center → http://{host}:{port}")
    import uvicorn
    # wsproto is a websockets-library-independent WS implementation; it avoids
    # handshake incompatibilities across uvicorn/websockets version combos.
    ws_impl = "wsproto"
    try:
        import wsproto  # noqa
    except Exception:
        ws_impl = "auto"
    uvicorn.run(app, host=host, port=port, log_level="warning", ws=ws_impl)
