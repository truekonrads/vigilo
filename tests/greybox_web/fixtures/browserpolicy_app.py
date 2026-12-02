"""Resettable two-origin browser-policy target, secure/vulnerable pairs."""
import threading
import time
from collections import Counter

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route


class Target:
    def __init__(self):
        self.state = Counter()
        self.hits = []
        self.resets = Counter()

    async def endpoint(self, req: Request):
        mode = req.path_params.get("mode", "secure")
        kind = req.path_params.get("kind", "shell")
        key = (mode, kind)
        self.hits.append((req.method, req.url.path, req.headers.get("origin"),
                          bool(req.cookies.get("sid"))))
        origin = req.headers.get("origin", "")
        own = f"{req.url.scheme}://{req.url.netloc}"
        vulnerable = mode == "vulnerable"
        headers = {}
        if vulnerable or origin == own:
            headers = {"Access-Control-Allow-Origin": origin,
                       "Access-Control-Allow-Credentials": "true",
                       "Access-Control-Allow-Methods": "POST, GET",
                       "Access-Control-Allow-Headers": "content-type,x-vigilo-probe"}
        if kind == "login":
            response = HTMLResponse("<!doctype html><body>Ready</body>")
            response.set_cookie("sid", "browser-sensitive-cookie", samesite="lax")
            return response
        if kind == "shell":
            return HTMLResponse("<!doctype html><body>Origin controller</body>")
        if req.url.path.endswith("/state"):
            return JSONResponse({"value": self.state[key]})
        if req.url.path.endswith("/reset"):
            if mode != "broken-reset":
                self.state[key] = 0
            self.resets[key] += 1
            return JSONResponse({"ok": True})
        if req.method == "OPTIONS":
            return Response(status_code=204, headers=headers)
        if req.method == "POST":
            if req.cookies.get("sid") and (vulnerable or mode == "preflight-only"
                                          or origin == own or kind == "storage"):
                self.state[key] = 1
            return JSONResponse({"ok": True}, headers=headers)
        if kind == "cors":
            return JSONResponse({"secret": "private-browser-record"} if req.cookies.get("sid")
                                else {"public": True}, headers=headers)
        if kind == "message":
            condition = "true" if vulnerable else "e.origin === location.origin"
            return HTMLResponse("""<!doctype html><body>Receiver<script>
              addEventListener('message', e => {
                if (CONDITION && e.data.action === 'touch')
                  fetch(location.pathname, {method:'POST', credentials:'include'});
              });</script></body>""".replace("CONDITION", condition))
        if kind == "storage":
            clear = "" if vulnerable else """localStorage.removeItem('private');
              sessionStorage.removeItem('private'); await caches.delete('private');
              document.querySelector('#private').textContent='';"""
            return HTMLResponse("""<!doctype html><body><div id=private>private-dom-value</div>
              <button id=logout>Logout</button><script>
              localStorage.setItem('private','private-local-value');
              sessionStorage.setItem('private','private-session-value');
              caches.open('private').then(c => c.put('/private-cache',new Response('private-cache-value')));
              document.querySelector('#logout').onclick=async () => {
                await fetch(location.pathname,{method:'POST'}); CLEAR
              };</script></body>""".replace("CLEAR", clear))
        return HTMLResponse("<!doctype html><body>Disposable form target</body>")

    def serve(self):
        import uvicorn
        app = Starlette(routes=[
            Route("/{mode}/{kind}/state", self.endpoint),
            Route("/{mode}/{kind}/reset", self.endpoint, methods=["POST"]),
            Route("/{mode}/{kind}", self.endpoint, methods=["GET", "POST", "OPTIONS"]),
        ])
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
