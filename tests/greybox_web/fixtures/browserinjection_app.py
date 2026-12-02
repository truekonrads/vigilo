"""Loopback DOM/stored sinks: real execution, sanitization and reset controls."""
import html
import json
import threading
import time

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route


class Target:
    def __init__(self):
        self.records = {"sample": "original synthetic value", "unrelated": "do not change"}
        self.hits = []
        self.on_view = None
        self.break_reset = False

    async def endpoint(self, req):
        self.hits.append((req.method, req.url.path))
        if req.url.path == "/record":
            return JSONResponse({"id": "sample", "value": self.records["sample"]})
        if req.url.path == "/write":
            data = await req.json()
            if not self.break_reset or data["value"] != "original synthetic value":
                self.records["sample"] = data["value"]
            return JSONResponse({"ok": True})
        kind, mode = req.path_params["kind"], req.path_params["mode"]
        if kind == "stored" and self.on_view:
            self.on_view()
        if mode == "failure":
            return HTMLResponse("<h1>Unavailable</h1>", status_code=503)
        if kind == "dom":
            assignment = "innerHTML" if mode == "vulnerable" else "textContent"
            selector = "#unrelated" if mode == "unrelated" else "#sink"
            extra = "document.querySelector('#unrelated').innerHTML = value;" if mode == "elsewhere" else ""
            return HTMLResponse("""<!doctype html><div id=sink></div><div id=unrelated></div>
              <script>const value = location.hash ? decodeURIComponent(location.hash.slice(1))
                : new URLSearchParams(location.search).get('value');
              document.querySelector(SELECTOR).ASSIGNMENT = value || ''; EXTRA</script>"""
                .replace("SELECTOR", json.dumps(selector)).replace("ASSIGNMENT", assignment)
                .replace("EXTRA", extra))
        value = self.records["sample"]
        if mode != "vulnerable":
            value = html.escape(value)
        return HTMLResponse(f"<!doctype html><div id=sink>{value}</div>")

    def serve(self):
        import uvicorn
        app = Starlette(routes=[Route("/record", self.endpoint),
            Route("/write", self.endpoint, methods=["PATCH"]),
            Route("/{kind}/{mode}", self.endpoint)])
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0,
            log_level="warning", lifespan="off", access_log=False))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        for _ in range(500):
            if server.started:
                break
            time.sleep(.01)
        assert server.started
        port = server.servers[0].sockets[0].getsockname()[1]
        return server, thread, f"http://127.0.0.1:{port}"
