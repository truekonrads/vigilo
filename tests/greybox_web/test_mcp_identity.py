"""Local MCP identity selection uses an active Vigilo user."""
from __future__ import annotations

import jwt
import pytest

from src.vigilo_mcp import api as mcp_api
from src.webapi.models import ROLE_ADMIN
from tests.greybox_web.conftest import (
    other_user_token, run_worker_once, start_run, user_id,
)
from tests.webapi.conftest import _make_user


async def test_mcp_defaults_to_sole_active_admin(
        admin_token, session_maker, monkeypatch):
    monkeypatch.setattr(mcp_api, "_session_maker", lambda: session_maker)
    monkeypatch.delenv("VIGILO_MCP_USER_EMAIL", raising=False)
    token = await mcp_api.local_user_token()
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["sub"] == str(await user_id(session_maker, "admin@example.com"))


async def test_mcp_prefers_configured_first_admin_with_multiple_admins(
        admin_token, session_maker, monkeypatch):
    await _make_user(session_maker, "second-admin@example.com", "pass12345", ROLE_ADMIN)
    monkeypatch.setattr(mcp_api, "_session_maker", lambda: session_maker)
    monkeypatch.delenv("VIGILO_MCP_USER_EMAIL", raising=False)
    monkeypatch.setenv("VIGILO_FIRST_ADMIN_EMAIL", "admin@example.com")
    token = await mcp_api.local_user_token()
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["sub"] == str(await user_id(session_maker, "admin@example.com"))


async def test_mcp_can_select_a_less_privileged_user(
        client, admin_token, session_maker, monkeypatch):
    await other_user_token(client, session_maker, email="analyst@example.com")
    monkeypatch.setattr(mcp_api, "_session_maker", lambda: session_maker)
    monkeypatch.setenv("VIGILO_MCP_USER_EMAIL", "analyst@example.com")
    token = await mcp_api.local_user_token()
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["sub"] == str(await user_id(session_maker, "analyst@example.com"))
    monkeypatch.setenv("VIGILO_MCP_USER_EMAIL", "missing@example.com")
    with pytest.raises(mcp_api.VigiloAPIError, match="active user"):
        await mcp_api.local_user_token()


async def test_mcp_work_orders_are_bounded_and_check_api_access(
        client, user_token, live_target, session_maker, monkeypatch):
    response = await start_run(client, user_token, live_target["id"])
    assert response.status_code == 201, response.text
    rid = response.json()["id"]
    await run_worker_once(session_maker)
    monkeypatch.setattr(mcp_api, "_session_maker", lambda: session_maker)
    api = mcp_api.VigiloAPI(base_url="http://test")
    checks = []

    async def allowed(method, path, **kwargs):
        checks.append((method, path))
        return {"status": "succeeded"}

    monkeypatch.setattr(api, "request", allowed)
    first = await api.work_orders(rid, limit=1)
    assert checks == [("GET", f"/greybox/runs/{rid}")]
    assert len(first["items"]) == 1
    assert first["next_before_seq"] is not None
    second = await api.work_orders(rid, limit=1,
                                   before_seq=first["next_before_seq"])
    assert second["items"][0]["id"] != first["items"][0]["id"]

    async def denied(method, path, **kwargs):
        raise mcp_api.VigiloAPIError("Vigilo API 404: Not found")

    monkeypatch.setattr(api, "request", denied)
    with pytest.raises(mcp_api.VigiloAPIError, match="404"):
        await api.work_orders(rid)
