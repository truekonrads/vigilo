"""ChatGPT plan sign-in validation and session refresh without live credentials."""
import base64
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from src.ai import chatgpt_plan


def _b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def test_id_token_signature_and_claims(monkeypatch):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_numbers()
    jwk = {"kid": "test", "kty": "RSA", "e": _b64(public.e.to_bytes(3, "big")),
           "n": _b64(public.n.to_bytes(256, "big"))}

    def get(url, timeout):
        if url.endswith("openid-configuration"):
            return httpx.Response(200, json={"jwks_uri": "https://auth.openai.com/keys"})
        return httpx.Response(200, json={"keys": [jwk]})

    monkeypatch.setattr(chatgpt_plan.httpx, "get", get)
    header = _b64(json.dumps({"alg": "RS256", "kid": "test"}).encode())
    claims = {"iss": chatgpt_plan.AUTH, "aud": "oaiapp_test", "nonce": "nonce",
              "exp": time.time() + 60, "sub": "user"}
    body = _b64(json.dumps(claims).encode())
    signature = private.sign(f"{header}.{body}".encode(), padding.PKCS1v15(),
                             hashes.SHA256())
    token = f"{header}.{body}.{_b64(signature)}"
    assert chatgpt_plan._validate_id_token(token, "oaiapp_test", "nonce")["sub"] == "user"
    with pytest.raises(RuntimeError, match="identity check"):
        chatgpt_plan._validate_id_token(token, "oaiapp_other", "nonce")
    with pytest.raises(RuntimeError, match="identity check"):
        chatgpt_plan._validate_id_token(token, "oaiapp_test", "wrong")


def test_refresh_rotates_credentials_atomically(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    monkeypatch.setattr(chatgpt_plan, "session_path", lambda: path)
    chatgpt_plan._write(path, {
        "client_id": "oaiapp_test", "refresh_token": "old-refresh",
        "access_token": "old-access", "expires_in": 1,
        "saved_at": time.time() - 100, "scopes": ["chatgpt.tokens.use.direct"],
    })

    def post(url, data, timeout):
        assert data["refresh_token"] == "old-refresh"
        return httpx.Response(200, json={"access_token": "new-access",
                                         "refresh_token": "new-refresh", "expires_in": 3600},
                              request=httpx.Request("POST", url))

    monkeypatch.setattr(chatgpt_plan.httpx, "post", post)
    assert chatgpt_plan.access_token() == "new-access"
    assert chatgpt_plan._read(path)["refresh_token"] == "new-refresh"
    assert path.stat().st_mode & 0o077 == 0


async def test_broker_requires_secret_and_returns_only_access_token(monkeypatch):
    from src.webapi.internal import create_internal_app
    monkeypatch.setenv("VIGILO_CHATGPT_BROKER_SECRET", "test-broker-secret")
    monkeypatch.setattr(chatgpt_plan, "local_access_token", lambda: "short-lived")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_internal_app()),
                                 base_url="http://internal") as client:
        refused = await client.get("/internal/v1/chatgpt/token")
        assert refused.status_code == 403
        allowed = await client.get("/internal/v1/chatgpt/token",
                                   headers={"X-Vigilo-Auth": "test-broker-secret"})
        assert allowed.status_code == 200
        assert allowed.json() == {"access_token": "short-lived"}
        assert allowed.headers["cache-control"] == "no-store"
