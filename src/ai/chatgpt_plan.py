"""Single-user ChatGPT plan credentials for a locally hosted Vigilo install.

Run ``uv run python -m src.ai.chatgpt_plan login`` on the host, with the
loopback callback forwarded from the browser machine when the host is remote.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import secrets
import tempfile
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

AUTH = "https://auth.openai.com"
RESOURCE = "https://api.openai.com/v1"
SCOPE = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"


def session_path() -> Path:
    return Path(os.environ.get("VIGILO_CHATGPT_SESSION_FILE", ".chatgpt-auth/session.json"))


def _encoded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _decoded(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _write(path: Path, value: dict) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise RuntimeError("ChatGPT session path cannot contain a symlink")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".session-")
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(value, output)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _read(path: Path) -> dict:
    if path.is_symlink():
        raise RuntimeError("ChatGPT session path cannot be a symlink")
    with path.open() as source:
        return json.load(source)


def session_connected() -> bool:
    if os.environ.get("VIGILO_CHATGPT_BROKER_URL"):
        return bool(os.environ.get("VIGILO_CHATGPT_BROKER_SECRET"))
    try:
        data = _read(session_path())
    except (FileNotFoundError, ValueError, OSError):
        return False
    return bool(data.get("access_token") and data.get("refresh_token") and
                "chatgpt.tokens.use.direct" in data.get("scopes", []))


def _validate_id_token(token: str, client_id: str, nonce: str) -> dict:
    header_data, payload_data, signature_data = token.split(".")
    header = json.loads(_decoded(header_data))
    claims = json.loads(_decoded(payload_data))
    if header.get("alg") != "RS256":
        raise RuntimeError("Unexpected ID token signature algorithm")
    discovery = httpx.get(f"{AUTH}/.well-known/openid-configuration", timeout=15).json()
    keys = httpx.get(discovery["jwks_uri"], timeout=15).json()["keys"]
    key = next((item for item in keys if item.get("kid") == header.get("kid")), None)
    if key is None or key.get("kty") != "RSA":
        raise RuntimeError("ID token signing key unavailable")
    public = rsa.RSAPublicNumbers(
        int.from_bytes(_decoded(key["e"]), "big"),
        int.from_bytes(_decoded(key["n"]), "big"),
    ).public_key()
    public.verify(_decoded(signature_data), f"{header_data}.{payload_data}".encode(),
                  padding.PKCS1v15(), hashes.SHA256())
    audience = claims.get("aud")
    if (claims.get("iss") != AUTH or client_id not in (audience if isinstance(audience, list) else [audience])
            or claims.get("nonce") != nonce or claims.get("exp", 0) <= time.time()
            or not claims.get("sub")):
        raise RuntimeError("ID token identity check failed")
    return claims


def login(port: int = 1455) -> None:
    path = session_path()
    prior = _read(path) if path.exists() else {}
    host_id = prior.get("ext_agent_host_id") or f"urn:uuid:{uuid.uuid4()}"
    if not prior.get("ext_agent_host_id"):
        _write(path, {**prior, "ext_agent_host_id": host_id})
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    client_id = prior.get("client_id") or "dynamic_agent_client"
    redirect = f"http://127.0.0.1:{port}/auth/callback"
    params = {
        "client_id": client_id, "ext_agent_host_id": host_id,
        "response_type": "code", "redirect_uri": redirect, "scope": SCOPE,
        "resource": RESOURCE, "state": state, "nonce": nonce,
        "code_challenge_method": "S256",
        "code_challenge": _encoded(hashlib.sha256(verifier.encode()).digest()),
    }
    if client_id == "dynamic_agent_client":
        params["agent_name_hint"] = "Vigilo"

    result: dict = {}

    class Callback(BaseHTTPRequestHandler):
        def do_GET(self):
            query = urlsplit(self.path)
            values = parse_qs(query.query)
            if query.path != "/auth/callback" or values.get("state", [""])[0] != state:
                self.send_error(400)
                return
            result.update({key: value[0] for key, value in values.items()})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Vigilo sign-in received. You can close this tab.")

        def log_message(self, *_args):
            pass  # OAuth callback URLs contain a one-time authorization code.

    with HTTPServer(("127.0.0.1", port), Callback) as server:
        server.timeout = 300
        print("Open this URL in your browser. If Vigilo is remote, forward port", port, "over SSH first:")
        print(f"{AUTH}/api/accounts/authorize?{urlencode(params)}", flush=True)
        deadline = time.monotonic() + 300
        while not result and time.monotonic() < deadline:
            server.handle_request()
    if not result or result.get("error"):
        raise RuntimeError(result.get("error") or "ChatGPT sign-in timed out")
    issued_id = result.get("client_id") or (client_id if client_id != "dynamic_agent_client" else "")
    if not issued_id or (client_id != "dynamic_agent_client" and issued_id != client_id):
        raise RuntimeError("ChatGPT client registration did not match")
    response = httpx.post(f"{AUTH}/api/accounts/oauth/token", data={
        "grant_type": "authorization_code", "client_id": issued_id,
        "code": result["code"], "code_verifier": verifier,
        "redirect_uri": redirect, "resource": RESOURCE,
    }, timeout=20)
    response.raise_for_status()
    tokens = response.json()
    if (tokens.get("token_type", "").lower() != "bearer" or
            not all(tokens.get(name) for name in ("access_token", "refresh_token", "id_token", "expires_in"))):
        raise RuntimeError("ChatGPT token exchange returned incomplete credentials")
    claims = _validate_id_token(tokens["id_token"], issued_id, nonce)
    scopes = tokens.get("scope", "").split()
    if "chatgpt.tokens.use.direct" not in scopes or "resource.invoke" not in scopes:
        raise RuntimeError("ChatGPT plan permission was not granted")
    if prior.get("subject") and prior["subject"] != claims["sub"]:
        raise RuntimeError("ChatGPT account changed during reauthorization")
    _write(path, {**tokens, "client_id": issued_id, "issuer": AUTH,
                  "subject": claims["sub"],
                  "email": claims.get("email", ""), "scopes": scopes,
                  "ext_agent_host_id": host_id, "saved_at": time.time()})
    print("Vigilo ChatGPT plan connected.")


def access_token() -> str:
    """Fetch a short-lived token from the isolated API credential broker."""
    broker = os.environ.get("VIGILO_CHATGPT_BROKER_URL", "")
    if broker:
        secret = os.environ.get("VIGILO_CHATGPT_BROKER_SECRET", "")
        if not secret:
            raise RuntimeError("ChatGPT credential broker secret is missing")
        response = httpx.get(f"{broker.rstrip('/')}/internal/v1/chatgpt/token",
                             headers={"X-Vigilo-Auth": secret}, timeout=20)
        response.raise_for_status()
        return response.json()["access_token"]
    return local_access_token()


def local_access_token() -> str:
    """Read or refresh the local session, serializing refresh across processes."""
    path = session_path()
    lock_path = path.with_suffix(".lock")
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = _read(path)
        if "chatgpt.tokens.use.direct" not in data.get("scopes", []):
            raise RuntimeError("ChatGPT plan permission missing; sign in again")
        if time.time() < data["saved_at"] + int(data["expires_in"]) - 120:
            return data["access_token"]
        response = httpx.post(f"{AUTH}/api/accounts/oauth/token", data={
            "grant_type": "refresh_token", "client_id": data["client_id"],
            "refresh_token": data["refresh_token"], "resource": RESOURCE,
        }, timeout=20)
        response.raise_for_status()
        refreshed = response.json()
        if (refreshed.get("token_type", "Bearer").lower() != "bearer" or
                not all(refreshed.get(name) for name in ("access_token", "refresh_token", "expires_in"))):
            raise RuntimeError("ChatGPT token refresh returned incomplete credentials")
        scopes = refreshed.get("scope", " ".join(data["scopes"])).split()
        if "chatgpt.tokens.use.direct" not in scopes:
            raise RuntimeError("ChatGPT plan permission expired; sign in again")
        data.update(refreshed)
        data["scopes"] = scopes
        data["saved_at"] = time.time()
        _write(path, data)
        return data["access_token"]


if __name__ == "__main__":
    import argparse
    import sys
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["login", "status"])
    parser.add_argument("--port", type=int, default=1455)
    args = parser.parse_args()
    if args.command == "login":
        try:
            login(args.port)
        except (RuntimeError, httpx.HTTPError) as exc:
            print(f"ChatGPT sign-in failed: {exc}", file=sys.stderr)
            raise SystemExit(1) from None
    else:
        if session_connected():
            session = _read(session_path())
            print("Connected:", session.get("email") or session.get("subject"))
        else:
            print("Not connected")
