"""Disposable authentication lab; no mailer, external network, sleeps or real users.

Secure and deliberately broken implementations share routes but differ in the
actual password/factor validation, replay and clock checks, not canned verdicts.
The authenticated audit readback is separate from action response bodies.
"""
from __future__ import annotations

import threading
import time

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

USER = "disposable_alice"
SESSION = "authpolicy-disposable-session-17"
PASSWORD = "Long-disposable-password-7!"
NEW_PASSWORD = "New-disposable-password-84!"
WEAK = "weakpass"
FACTOR = "disposable-factor-739251"
OTP = "739251"
INVALID = "invalid-disposable-factor-72"


class Lab:
    def __init__(self):
        self.states = {}
        self.expired = set()
        self.hits = []
        self.messages = []
        self.fail_reset = False
        self.fail_reset_after = None
        self.reset_calls = 0
        self.no_effect = False
        self.inert_invalid = False
        self.bad_principal = False
        self.public_proof = False
        self.control_broken = False
        self.no_messages = False
        self.uncontrolled = False
        self.hidden_messages = False
        self.redirect_to = None

    def state(self, key):
        return self.states.setdefault(key, {"changed": False, "uses": 0,
                                            "factor_verified": False,
                                            "message_delivered": False})

    async def handle(self, request: Request):
        self.hits.append((request.method, request.url.path))
        authed = request.cookies.get("lab") == SESSION
        if request.url.path == "/sink":
            return JSONResponse({"controlled": not self.uncontrolled, "disposable": True,
                                 "messages": 0 if self.hidden_messages else len(self.messages)})
        mode, kind, action = (request.path_params[k] for k in ("mode", "kind", "action"))
        key = mode, kind
        state = self.state(key)
        if action == "proof":
            if not authed and not self.public_proof:
                return JSONResponse({}, status_code=401)
            return JSONResponse({"subject": "other-user" if self.bad_principal else USER, **state})
        if not authed:
            return JSONResponse({}, status_code=401)
        if action == "reset":
            self.reset_calls += 1
            if self.fail_reset or self.fail_reset_after is not None and self.reset_calls >= self.fail_reset_after:
                return JSONResponse({}, status_code=500)
            self.states.pop(key, None)
            self.expired.discard(key)
            return JSONResponse({"reset": True})
        if action == "clock":
            # Synthetic clock; expiry is independent of use/replay.
            self.expired.add(key)
            return JSONResponse({"advanced": True, "expired": True})
        if self.redirect_to:
            return RedirectResponse(self.redirect_to, status_code=307)
        try:
            fields = (dict(request.query_params) if request.method == "GET" else
                      await request.json() if await request.body() else {})
        except ValueError:
            return JSONResponse({}, status_code=400)
        if not isinstance(fields, dict):
            return JSONResponse({}, status_code=400)
        password, factor = fields.get("password"), fields.get("factor")
        valid = False
        if kind == "password":
            valid = isinstance(password, str) and len(password) >= 12
        elif kind == "password_change":
            valid = password == NEW_PASSWORD and fields.get("current_password") == PASSWORD
        elif kind == "registration":
            valid = isinstance(password, str) and len(password) >= 12 and factor == FACTOR
        elif kind in {"activation", "recovery", "mfa_enrollment"}:
            valid = factor == FACTOR
        elif kind in {"otp_replay", "otp_expiry"}:
            valid = (factor == OTP and (state["uses"] == 0 or mode == "replay_only")
                     and (key not in self.expired or mode == "expiry_only"))
        elif kind == "alternate_recovery":
            valid = password == PASSWORD and factor == FACTOR
        if self.control_broken:
            valid = False
        accepted = valid or mode == "vulnerable" and not self.control_broken
        if not accepted:
            return JSONResponse({"accepted": False}, status_code=403)
        if not self.no_effect and not (self.inert_invalid and not valid):
            state["changed"] = True
            state["uses"] += 1
            state["factor_verified"] = True
            if not self.no_messages:
                # A local list is the entire delivery transport. No email/SMS API.
                self.messages.append({"recipient": USER, "kind": kind})
                state["message_delivered"] = True
        # Echo under an innocuous key to exercise registration before recorder.
        return JSONResponse({"accepted": True, "echo": factor or password})

    def app(self):
        return Starlette(routes=[Route("/sink", self.handle),
            Route("/{mode}/{kind}/{action}", self.handle, methods=["GET", "POST"])])


def serve():
    import uvicorn

    lab = Lab()
    server = uvicorn.Server(uvicorn.Config(lab.app(), host="127.0.0.1", port=0,
        log_level="warning", lifespan="off", access_log=False))
    threading.Thread(target=server.run, daemon=True, name="authpolicy-lab").start()
    while not server.started:
        time.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    return server, f"http://127.0.0.1:{port}/", lab
