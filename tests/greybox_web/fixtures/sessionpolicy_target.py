"""Disposable loopback session harness: cookie store and signed self-contained tokens.

The vulnerable profile clears a browser cookie but never revokes the credential.
Its absolute timeout also incorrectly uses last activity. All time is local state.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Target:
    def __init__(self, secure=True, bearer=False, timeout=None, break_control=False,
                 bad_event=False, public=False, workflow=False, fault=None):
        self.secure, self.bearer, self.timeout = secure, bearer, timeout
        self.break_control, self.bad_event, self.public = break_control, bad_event, public
        self.workflow, self.fault = workflow, fault
        self.now = 0
        self.revoked = set()
        self.activity = {name: 0 for name in ("old", "boundary", "control", "actor", "peer")}
        self.key = b"disposable-harness-signing-key"
        self.material = {name: self.token(name) for name in self.activity}
        self.requests = []
        self.password = "fixture-member-password"
        self.replacement = "fixture-replacement-password"
        self.state = {"enabled": True, "factor_version": 1, "logins": 0, "logouts": 0, "changes": 0}
        self.order = ["old", "peer"]
        self.challenges = {}
        self.grants = {}
        self.original_material = dict(self.material)
        self.experiments = []

    def baseline(self):
        return {**self.state, "clock": self.now, "active_sessions": len(set(self.material) - self.revoked),
                "password_baseline": self.password == "fixture-member-password",
                "grants": len(self.grants), "challenges": len(self.challenges)}

    def reset(self):
        self.experiments.append({"state": dict(self.state), "clock": self.now, "revoked": set(self.revoked),
                                 "order": list(self.order), "material": dict(self.material),
                                 "replacement_used": self.password == self.replacement,
                                 "activity": dict(self.activity), "challenges": dict(self.challenges)})
        if self.fault == "ineffective-reset":
            return
        self.now = 0
        self.revoked.clear()
        self.password = "fixture-member-password"
        self.state = {"enabled": True, "factor_version": 1, "logins": 0, "logouts": 0, "changes": 0}
        self.material = dict(self.original_material)
        self.activity = {name: 0 for name in self.material}
        self.order = ["old", "peer"]
        self.challenges.clear()
        self.grants.clear()

    def issue(self):
        self.state["logins"] += 1
        sid = "issued-" + str(self.state["logins"])
        self.activity[sid] = self.now
        self.material[sid] = self.token(sid)
        self.order.append(sid)
        return sid

    def token(self, name):
        payload = f"{name}.issued-0"
        return payload + "." + hmac.new(self.key, payload.encode(), hashlib.sha256).hexdigest()

    def identity(self, headers):
        value = headers.get("Authorization", "").removeprefix("Bearer ") if self.bearer \
            else headers.get("Cookie", "").removeprefix("sid=")
        # Signed tokens validate independently of the server-side cookie table.
        if self.bearer:
            parts = value.rsplit(".", 1)
            if len(parts) != 2 or not hmac.compare_digest(
                    hmac.new(self.key, parts[0].encode(), hashlib.sha256).hexdigest(), parts[1]):
                return None
            name = parts[0].split(".")[0]
            return name if name in self.activity else None
        return next((name for name, token in self.material.items() if value == token), None)


@contextmanager
def serve(**kwargs):
    target = Target(**kwargs)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, status, data, clear=False, issued=None):
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if clear:
                self.send_header("Set-Cookie", "sid=; Max-Age=0; Path=/")
            if issued and not target.bearer:
                self.send_header("Set-Cookie", f"sid={target.material[issued]}; HttpOnly; Path=/")
            self.end_headers()
            self.wfile.write(body)

        def handle_request(self):
            name = target.identity(self.headers)
            target.requests.append((self.command, self.path, name))
            if self.path == "/baseline" and self.command == "GET" and name == "actor":
                self.respond(200, target.baseline())
                return
            if self.path == "/reset" and self.command == "POST" and name == "actor":
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                target.reset()
                self.respond(200, {"reset": True})
                return
            if target.workflow and self.path != "/protected":
                self.workflow_request(name)
                return
            if self.path == "/protected":
                allowed = name is not None and name not in target.revoked
                if target.workflow and name not in ("actor", "control") and not target.state["enabled"] and target.secure:
                    allowed = False
                if name in ("old", "boundary") and target.timeout:
                    epoch = 0 if target.timeout == "absolute_timeout" and target.secure \
                        else target.activity[name]
                    allowed = allowed and target.now - epoch < 10
                    if not target.secure and target.timeout == "idle_timeout":
                        allowed = True
                if allowed:
                    target.activity[name] = target.now
                body = {"resource": "synthetic"} if allowed or target.public else {}
                if allowed and target.workflow:
                    body["session_id"] = name
                self.respond(200 if allowed or target.public else 401, body)
            elif self.path == "/clock" and self.command == "POST" and name == "actor":
                doc = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                target.now += doc["advance_seconds"]
                answer = {"advanced_seconds": doc["advance_seconds"], "elapsed_seconds": target.now}
                if doc["advance_seconds"] == 0:
                    answer["session_ages"] = {"old": target.now, "boundary": target.now}
                self.respond(200, answer)
            elif self.path == "/event" and name == "actor":
                if target.bad_event:
                    self.respond(500, {})
                    return
                if target.secure:
                    target.revoked.add("old")
                if target.break_control:
                    target.revoked.add("control")
                self.respond(200, {}, clear=True)
            else:
                self.respond(404, {})

        def workflow_request(self, name):
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if self.path == "/state" and name == "actor":
                self.respond(200, target.state if target.fault != "state" else {**target.state, "logouts": 99})
            elif self.path == "/inventory" and name in target.order and name not in target.revoked:
                sessions = [sid for sid in target.order if sid not in target.revoked]
                if target.fault == "inventory":
                    sessions.append("control")
                self.respond(200, {"sessions": [{"id": sid} for sid in sessions]})
            elif self.path in ("/login", "/sessions/new", "/disable/verify-login", "/factor/verify-login"):
                valid = data.get("user") == "member" and data.get("password") == target.password and target.state["enabled"]
                if not valid:
                    self.respond(403, {})
                    return
                if self.path.endswith("verify-login"):
                    self.respond(200, {"authenticated": True})
                    return
                sid = target.issue()
                if self.path == "/login" and name is not None and target.secure:
                    target.revoked.add(name)
                if self.path == "/sessions/new" and target.secure:
                    active = [s for s in target.order if s not in target.revoked]
                    target.revoked.update(active[:-3])
                answer = {"session_id": sid}
                if target.bearer:
                    answer["access_token"] = target.material[sid]
                self.respond(200, answer, issued=sid)
            elif self.path == "/logout" and name is not None:
                target.state["logouts"] += 1
                if target.secure:
                    target.revoked.add(name)
                self.respond(200, {"logged_out": True}, clear=True)
            elif self.path in ("/disable", "/factor") and name == "actor":
                if self.path == "/disable":
                    target.state["enabled"] = False
                else:
                    target.password = data["password"]
                    target.state["factor_version"] += 1
                if target.secure:
                    target.revoked.update(target.order)
                self.respond(200, {"updated": True})
            elif self.path == "/terminate" and name == "peer":
                sid = data.get("session_id")
                if sid not in target.order:
                    self.respond(404, {})
                    return
                if target.secure:
                    target.revoked.add(sid)
                self.respond(200, {"terminated": sid})
            elif self.path == "/clock" and name == "actor":
                target.now += data["advance_seconds"]
                self.respond(200, {"advanced_seconds": data["advance_seconds"], "elapsed_seconds": target.now})
            elif self.path in ("/sensitive", "/other-sensitive") and name is not None:
                grant = target.grants.get("old" if target.fault == "session-binding" else name)
                bound = grant and (grant[0] == self.path or target.fault == "binding")
                fresh = grant and (target.now - grant[1] < 10 or target.fault == "freshness")
                if not target.secure or bound and fresh:
                    target.state["changes"] += 1
                    self.respond(200, {"changed": True})
                else:
                    challenge = hmac.new(target.key, f"{name}:{self.path}".encode(), hashlib.sha256).hexdigest()
                    target.challenges[(name, self.path)] = challenge
                    self.respond(401, {"challenge": challenge})
            elif self.path == "/reauth" and name is not None:
                valid = data.get("password") == target.password or target.fault == "proof"
                valid &= data.get("challenge") == target.challenges.get((name, data.get("action"))) \
                    or target.fault == "challenge"
                if valid:
                    target.grants[name] = (data["action"], target.now)
                self.respond(200 if valid else 403, {"reauthenticated": bool(valid)})
            else:
                self.respond(404, {})

        do_GET = handle_request
        do_POST = handle_request

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield target, f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
