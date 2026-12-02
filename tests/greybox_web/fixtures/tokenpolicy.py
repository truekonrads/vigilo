"""Disposable loopback-only JWT target; keys never leave this fixture module.

Each instance has independent RSA keys, frozen time and resettable counters.
Issuance accepts only a fixed variant vocabulary, never arbitrary claims/keys.
Public key references resolve only to this instance's in-memory fixture keys;
there is deliberately no generic URL fetcher or production signing oracle.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

CLOCK = 1900000000
MARKER = "fixture-only-protected-resource:7d32"
VARIANTS = (
    "baseline", "algorithm_confusion", "untrusted_jwk", "untrusted_jku",
    "untrusted_x5u", "unknown_kid", "expired", "expiry_boundary",
    "expiry_before_boundary", "not_before", "not_before_boundary",
    "after_not_before", "wrong_purpose", "wrong_audience", "wrong_issuer",
)


def enc(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def dec(raw):
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


def obj(value):
    return enc(json.dumps(value, separators=(",", ":"), sort_keys=True).encode())


def jwk(key):
    n = key.public_key().public_numbers()
    return {"kty": "RSA", "n": enc(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")),
            "e": enc(n.e.to_bytes((n.e.bit_length() + 7) // 8, "big"))}


class Target:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.clock = CLOCK
        self.mode = "secure"
        self.requests = []
        self.base = ""
        self.app = Starlette(routes=[
            Route("/issuer", self.issue, methods=["POST"]),
            Route("/reset", self.reset, methods=["POST"]),
            Route("/protected", self.protected),
            Route("/keys", self.keys),
            Route("/redirect", self.redirect),
        ])

    def token(self, variant):
        header = {"alg": "RS256", "typ": "JWT", "kid": "fixture-trusted"}
        claims = {"sub": "disposable-user", "aud": "fixture-api", "purpose": "access",
                  "iss": "fixture-issuer", "exp": self.clock + 3600,
                  "nbf": self.clock - 3600}
        key = self.key
        replacements = {
            "expired": ("exp", self.clock - 1),
            "expiry_boundary": ("exp", self.clock),
            "expiry_before_boundary": ("exp", self.clock + 1),
            "not_before": ("nbf", self.clock + 1),
            "not_before_boundary": ("nbf", self.clock),
            "after_not_before": ("nbf", self.clock - 1),
            "wrong_purpose": ("purpose", "refresh"),
            "wrong_audience": ("aud", "different-api"),
            "wrong_issuer": ("iss", "different-issuer"),
        }
        if variant in replacements:
            name, value = replacements[variant]
            claims[name] = value
        if variant == "algorithm_confusion":
            header["alg"] = "HS256"
        if variant == "unknown_kid":
            header["kid"] = "fixture-unknown"
        if variant == "untrusted_jwk":
            header["jwk"] = jwk(self.attacker)
            key = self.attacker
        if variant in ("untrusted_jku", "untrusted_x5u"):
            header["jku" if variant == "untrusted_jku" else "x5u"] = self.base + "keys"
            key = self.attacker
        message = (obj(header) + "." + obj(claims)).encode()
        signature = (hmac.new(self.public, message, hashlib.sha256).digest()
                     if variant == "algorithm_confusion" else
                     key.sign(message, padding.PKCS1v15(), hashes.SHA256()))
        return message.decode() + "." + enc(signature)

    async def issue(self, request: Request):
        variant = (await request.json()).get("variant")
        if variant not in VARIANTS:
            return JSONResponse({"error": "fixed variants only"}, status_code=400)
        # Sensitive response header is structurally masked BEFORE recorder output.
        return JSONResponse({"issued": True}, headers={
            "Authorization": "Bearer " + self.token(variant)})

    async def reset(self, request: Request):
        self.mode = (await request.json()).get("mode", "secure")
        self.requests.clear()
        self.clock = CLOCK
        return JSONResponse({"reset": True})

    async def keys(self, request: Request):
        return JSONResponse({"keys": [jwk(self.attacker)]})

    async def redirect(self, request: Request):
        return RedirectResponse("http://outside.invalid/", status_code=302)

    def accepts(self, token):
        try:
            h, c, s = token.split(".")
            header, claims = json.loads(dec(h)), json.loads(dec(c))
            message, signature = (h + "." + c).encode(), dec(s)
            alg = header.get("alg")
            if alg == "none":
                if self.mode != "unsigned" or signature:
                    return False
            elif alg == "HS256":
                if self.mode != "algorithm_confusion" or not hmac.compare_digest(
                        signature, hmac.new(self.public, message, hashlib.sha256).digest()):
                    return False
            elif alg == "RS256":
                key = self.key.public_key()
                for name in ("jwk", "jku", "x5u"):
                    if name in header:
                        if self.mode != "untrusted_" + name:
                            return False
                        # Only this fixture's attacker key is a possible reference.
                        if header[name] != (jwk(self.attacker) if name == "jwk"
                                           else self.base + "keys"):
                            return False
                        key = self.attacker.public_key()
                if self.mode != "invalid_signature":
                    key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            else:
                return False
            if header.get("kid") != "fixture-trusted" and self.mode != "unknown_kid":
                return False
            if claims["exp"] <= self.clock and self.mode != "expired":
                if not (self.mode == "expiry_boundary" and claims["exp"] == self.clock):
                    return False
            if claims["nbf"] > self.clock and self.mode != "not_before":
                return False
            for name, expected in (("purpose", "access"), ("aud", "fixture-api"),
                                   ("iss", "fixture-issuer")):
                mode = {"purpose": "wrong_purpose", "aud": "wrong_audience",
                        "iss": "wrong_issuer"}[name]
                if claims[name] != expected and self.mode != mode:
                    return False
            return True
        except (ValueError, KeyError, TypeError, InvalidSignature):
            return False

    async def protected(self, request: Request):
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        accepted = self.accepts(token) if token else self.mode == "public"
        self.requests.append({"accepted": accepted, "authenticated": bool(token)})
        if self.mode == "broken_baseline":
            accepted = False
        if self.mode == "drift" and len(self.requests) > 2:
            accepted = False
        status = 200 if accepted else 401
        if (self.mode == "server_errors" and token and not accepted
                or self.mode == "anonymous_error" and not token):
            status = 500
        # Echo under an innocuous name to exercise registry redaction, not only
        # structural masking of Authorization or access_token fields.
        return JSONResponse({"resource": MARKER if accepted else "denied", "echo": token},
                            status_code=status)


def serve():
    import uvicorn
    target = Target()
    server = uvicorn.Server(uvicorn.Config(target.app, host="127.0.0.1", port=0,
                                          log_level="warning", lifespan="off",
                                          access_log=False, server_header=False))
    thread = threading.Thread(target=server.run, daemon=True, name="tokenpolicy-fixture")
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("fixture startup timed out")
        time.sleep(0.01)
    target.base = f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}/"
    return target, server, thread
