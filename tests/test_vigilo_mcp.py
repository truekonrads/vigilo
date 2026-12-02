"""The MCP adapter keeps output bounded and routes mutations through Vigilo."""
from __future__ import annotations

import uuid
import json

import pytest
from mcp import Client
import httpx

from src.vigilo_mcp import server
from src.vigilo_mcp import api as mcp_api

RID = str(uuid.uuid4())


class FakeAPI:
    def __init__(self) -> None:
        self.calls = []

    async def work_orders(self, run_id, **kwargs):
        self.calls.append(("WORK_ORDERS", run_id, kwargs, None))
        return {"items": [{"id": "work-1", "status": "running"}],
                "next_before_seq": None}

    async def request(self, method, path, *, params=None, body=None):
        self.calls.append((method, path, params, body))
        if path.endswith("/events"):
            return {"items": [{"seq": 12, "kind": "work_order.started",
                               "summary": "started", "data": {"raw": "large"}}],
                    "last_seq": 12}
        if path.endswith("/hints"):
            return {"items": [{"status": "open", "text": "focus here"}]}
        if "/traffic/" in path:
            return {"request": {"body": "x" * 5000},
                    "response": {"body": "y" * 5000}}
        return {"id": RID, "status": "running", "last_seq": 12,
                "counters": {"requests": 10}}


@pytest.fixture
def fake_api(monkeypatch):
    fake = FakeAPI()
    monkeypatch.setattr(server, "api", fake)
    return fake


async def test_diagnosis_is_compact_and_tracks_active_work(fake_api):
    result = await server.diagnose_greybox_run(RID)
    assert result["run"]["status"] == "running"
    assert result["active_work_orders"][0]["id"] == "work-1"
    assert result["open_hints"][0]["text"] == "focus here"
    assert "data" not in result["recent_events"][0]
    assert result["next_event_seq"] == 12
    assert all(call[1].startswith(f"/greybox/runs/{RID}")
               if call[0] != "WORK_ORDERS" else call[1] == RID
               for call in fake_api.calls)


async def test_event_detail_and_body_access_are_explicit(fake_api):
    event = await server.get_run_event(RID, 12)
    assert event["data"] == {"raw": "large"}
    exchange = await server.get_traffic_exchange(RID, 1)
    assert "body" not in exchange["request"]
    exchange = await server.get_traffic_exchange(RID, 1, include_bodies=True)
    assert len(exchange["response"]["body"]) == 4000
    assert exchange["response"]["mcp_body_clipped"] is True


async def test_run_control_requires_confirmation(fake_api):
    with pytest.raises(ValueError, match="confirmation"):
        await server.cancel_greybox_run(RID, confirm=False)
    with pytest.raises(ValueError, match="confirmation"):
        await server.resume_greybox_run(RID, confirm=False)
    with pytest.raises(ValueError, match="confirmation"):
        await server.start_greybox_run(RID, confirm=False)
    with pytest.raises(ValueError, match="confirmation"):
        await server.start_whitebox_run(RID, confirm=False)
    assert fake_api.calls == []
    await server.cancel_greybox_run(RID, confirm=True, reason="requested")
    assert fake_api.calls[-1][1] == f"/greybox/runs/{RID}/cancel"
    await server.start_greybox_run(RID, confirm=True)
    assert fake_api.calls[-1][3]["authorization_confirmed"] is True
    assert len(fake_api.calls[-1][3]["idempotency_key"]) >= 8


async def test_mcp_lists_the_run_tools():
    tools = await server.mcp.list_tools()
    names = {tool.name for tool in tools}
    assert {"diagnose_greybox_run", "list_work_orders", "add_run_hint",
            "list_greybox_targets", "start_greybox_run",
            "cancel_greybox_run"} <= names


async def test_mcp_protocol_calls_tool(fake_api):
    async with Client(server.mcp) as client:
        result = await client.call_tool("get_greybox_run", {"run_id": RID})
    assert json.loads(result.content[0].text)["status"] == "running"
    assert fake_api.calls[0][1] == f"/greybox/runs/{RID}"


async def test_local_api_uses_bearer_and_omits_empty_query_values(monkeypatch):
    seen = []
    real_client = httpx.AsyncClient

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"items": []})

    def make_client(**kwargs):
        assert kwargs["trust_env"] is False
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(mcp_api.httpx, "AsyncClient", make_client)

    async def token():
        return "test-only-token"

    api = mcp_api.VigiloAPI(base_url="http://127.0.0.1:8080",
                             token_provider=token)
    assert await api.request("GET", "/greybox/runs", params={
        "status": None, "limit": 10}) == {"items": []}
    assert seen[0].headers["authorization"] == "Bearer test-only-token"
    assert "status" not in seen[0].url.params
    assert seen[0].url.params["limit"] == "10"


def test_mcp_api_url_is_internal_only(monkeypatch):
    monkeypatch.setenv("VIGILO_MCP_API_URL", "https://outside.example/mcp")
    with pytest.raises(mcp_api.VigiloAPIError, match="local Vigilo API"):
        mcp_api.VigiloAPI()
    monkeypatch.setenv("VIGILO_MCP_API_URL", "http://api:8080")
    assert mcp_api.VigiloAPI().base_url == "http://api:8080"
