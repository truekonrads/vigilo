"""Vigilo's local stdio MCP server.

Launch with ``docker exec -i <api-container> python -m src.vigilo_mcp``.
No port is opened. Tool output is bounded so a long scan does not overwhelm the
client's context; cursors let the client inspect more when needed.
"""
from __future__ import annotations

import logging
import json
import uuid
from typing import Literal

from mcp.server import MCPServer

from src.vigilo_mcp.api import VigiloAPI

mcp = MCPServer(
    "Vigilo",
    instructions=(
        "Inspect Vigilo runs through its public API. Start with diagnose_greybox_run, "
        "then page through events or work orders and inspect evidence by ID. "
        "Hints guide only in-scope work. Never cancel or resume a run without "
        "the user's explicit request."
    ),
)
# MCP configures root logging at INFO; HTTP client request logs can contain
# analyst search text in URLs, so keep those off the client's stderr.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
api = VigiloAPI()


def _id(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError) as exc:
        raise ValueError("Expected a UUID") from exc


def _limit(value: int, maximum: int = 100) -> int:
    if not 1 <= value <= maximum:
        raise ValueError(f"limit must be between 1 and {maximum}")
    return value


def _event(row: dict, *, detail: bool = False) -> dict:
    keys = ("seq", "ts", "kind", "level", "summary", "status", "agent_name",
            "work_order_id", "tool_call_id", "refs")
    out = {key: row.get(key) for key in keys}
    if detail:
        payload = row.get("data") or {}
        encoded = json.dumps(payload, ensure_ascii=False)
        if len(encoded) > 8000:
            out["data_excerpt"] = encoded[:8000]
            out["data_truncated"] = True
        else:
            out["data"] = payload
    return out


@mcp.tool()
async def list_analyses(mode: Literal["all", "greybox", "whitebox"] = "all",
                        status: str | None = None, query: str | None = None,
                        limit: int = 20, cursor: str | None = None) -> dict:
    """Find recent scans across both modes, with a cursor for older scans."""
    return await api.request("GET", "/analyses", params={
        "mode": mode, "status": status, "q": query, "limit": _limit(limit, 100),
        "cursor": cursor})


@mcp.tool()
async def list_greybox_targets(query: str | None = None, archived: bool = False,
                               limit: int = 20, cursor: str | None = None) -> dict:
    """Find saved greybox targets without exposing their credential secrets."""
    return await api.request("GET", "/greybox/targets", params={
        "q": query, "archived": archived, "limit": _limit(limit, 100),
        "cursor": cursor})


@mcp.tool()
async def get_greybox_target(target_id: str) -> dict:
    """Read a target's scope and configured checks before starting a scan."""
    return await api.request("GET", f"/greybox/targets/{_id(target_id)}")


@mcp.tool()
async def list_greybox_runs(target_id: str | None = None, status: str | None = None,
                            limit: int = 20, cursor: str | None = None) -> dict:
    """List greybox runs, optionally filtered by target or status."""
    return await api.request("GET", "/greybox/runs", params={
        "target_id": _id(target_id) if target_id else None,
        "status": status, "limit": _limit(limit, 100), "cursor": cursor})


@mcp.tool()
async def get_whitebox_run(run_id: str) -> dict:
    """Get the status and current phase of a whitebox run."""
    return await api.request("GET", f"/runs/{_id(run_id)}")


@mcp.tool()
async def start_greybox_run(target_id: str, confirm: bool,
                            idempotency_key: str | None = None) -> dict:
    """Start an authorized target only when the user explicitly requests a scan."""
    if not confirm:
        raise ValueError("Explicit confirmation is required to start a scan")
    return await api.request(
        "POST", f"/greybox/targets/{_id(target_id)}/runs",
        body={"authorization_confirmed": True,
              "idempotency_key": idempotency_key or str(uuid.uuid4())})


@mcp.tool()
async def start_whitebox_run(job_id: str, confirm: bool) -> dict:
    """Start an existing whitebox job only when the user requests it."""
    if not confirm:
        raise ValueError("Explicit confirmation is required to start a job")
    return await api.request("POST", f"/jobs/{_id(job_id)}/run")


@mcp.tool()
async def get_greybox_run(run_id: str) -> dict:
    """Get run state, scope, limits, counters, authentication and coverage verdict."""
    return await api.request("GET", f"/greybox/runs/{_id(run_id)}")


@mcp.tool()
async def diagnose_greybox_run(run_id: str) -> dict:
    """Compact live diagnosis: state, recent events, errors, active work and hints."""
    rid = _id(run_id)
    run = await api.request("GET", f"/greybox/runs/{rid}")
    recent = await api.request("GET", f"/greybox/runs/{rid}/events",
                               params={"limit": 30})
    errors = await api.request("GET", f"/greybox/runs/{rid}/events",
                               params={"limit": 20, "level": "error"})
    work = await api.work_orders(rid, limit=20, status="pending,running")
    hints = await api.request("GET", f"/greybox/runs/{rid}/hints")
    return {
        "run": {key: run.get(key) for key in (
            "id", "target", "status", "phase", "end_reason", "error_summary",
            "counters", "limits", "auth_states", "coverage_verdict",
            "last_seq", "heartbeat_at", "last_event_at", "resumable")},
        "recent_events": [_event(x) for x in recent.get("items", [])],
        "recent_errors": [_event(x) for x in errors.get("items", [])],
        "active_work_orders": work.get("items", []),
        "open_hints": [x for x in hints.get("items", []) if x.get("status") == "open"][:20],
        "next_event_seq": recent.get("last_seq"),
        "next_work_order_before_seq": work.get("next_before_seq"),
    }


@mcp.tool()
async def list_run_events(run_id: str, limit: int = 50,
                          after_seq: int | None = None,
                          before_seq: int | None = None,
                          kinds: str | None = None, level: str | None = None,
                          query: str | None = None,
                          work_order_id: str | None = None) -> dict:
    """Page run activity. Use after_seq for live polling and before_seq for history."""
    if after_seq is not None and before_seq is not None:
        raise ValueError("after_seq and before_seq are mutually exclusive")
    data = await api.request("GET", f"/greybox/runs/{_id(run_id)}/events",
                             params={"limit": _limit(limit), "after_seq": after_seq,
                                     "before_seq": before_seq, "kinds": kinds,
                                     "level": level, "q": query,
                                     "work_order_id": _id(work_order_id)
                                     if work_order_id else None})
    data["items"] = [_event(x) for x in data.get("items", [])]
    return data


@mcp.tool()
async def get_run_event(run_id: str, seq: int) -> dict:
    """Inspect one event including its structured, redacted data and references."""
    if seq < 1:
        raise ValueError("seq must be positive")
    data = await api.request("GET", f"/greybox/runs/{_id(run_id)}/events",
                             params={"after_seq": seq - 1, "limit": 1})
    items = data.get("items", [])
    if not items or items[0].get("seq") != seq:
        raise ValueError("Event not found")
    return _event(items[0], detail=True)


@mcp.tool()
async def list_work_orders(run_id: str, status: str | None = None,
                           tool: str | None = None, limit: int = 50,
                           before_seq: int | None = None) -> dict:
    """Inspect queued, running, failed or finished work without loading the graph."""
    return await api.work_orders(_id(run_id), status=status, tool=tool,
                                 limit=_limit(limit), before_seq=before_seq)


@mcp.tool()
async def get_exploration_node(run_id: str, node_id: str) -> dict:
    """Inspect a graph node with its work order, neighbours and exchange links."""
    data = await api.request(
        "GET", f"/greybox/runs/{_id(run_id)}/graph/exploration/nodes/{_id(node_id)}")
    node = data.get("node") or {}
    payload = node.get("data") or {}
    encoded = json.dumps(payload, ensure_ascii=False)
    if len(encoded) > 8000:
        node["data_excerpt"] = encoded[:8000]
        node["data_truncated"] = True
        node.pop("data", None)
    return data


@mcp.tool()
async def list_run_traffic(run_id: str, limit: int = 30,
                           after_id: int | None = None, host: str | None = None,
                           status_code: int | None = None,
                           work_order_id: str | None = None,
                           blocked: bool | None = None) -> dict:
    """Find HTTP exchanges by host, response, work order or block status."""
    return await api.request("GET", f"/greybox/runs/{_id(run_id)}/traffic",
                             params={"limit": _limit(limit), "after_id": after_id,
                                     "host": host, "status_code": status_code,
                                     "work_order_id": _id(work_order_id)
                                     if work_order_id else None,
                                     "blocked": blocked})


@mcp.tool()
async def get_traffic_exchange(run_id: str, exchange_id: int,
                               include_bodies: bool = False) -> dict:
    """Inspect one redacted HTTP exchange. Bodies are opt-in and capped."""
    if exchange_id < 0:
        raise ValueError("exchange_id must be non-negative")
    data = await api.request(
        "GET", f"/greybox/runs/{_id(run_id)}/traffic/{exchange_id}")
    for side in ("request", "response"):
        part = data.get(side) or {}
        body = part.get("body")
        if not include_bodies:
            part.pop("body", None)
        elif isinstance(body, str) and len(body) > 4000:
            part["body"] = body[:4000]
            part["mcp_body_clipped"] = True
    return data


@mcp.tool()
async def list_run_findings(run_id: str, status: str | None = None,
                            severity: str | None = None, limit: int = 50) -> dict:
    """List finding summaries; fetch a finding separately for its evidence."""
    data = await api.request("GET", f"/greybox/runs/{_id(run_id)}/findings",
                             params={"status": status, "severity": severity})
    items = data.get("items", [])
    data["items"] = items[:_limit(limit)]
    data["mcp_truncated"] = len(items) > limit
    return data


@mcp.tool()
async def get_run_finding(run_id: str, finding_id: str) -> dict:
    """Get a finding's verification, evidence references and remediation."""
    data = await api.request(
        "GET", f"/greybox/runs/{_id(run_id)}/findings/{_id(finding_id)}")
    evidence = data.get("evidence") or []
    data["evidence"] = evidence[:20]
    data["mcp_evidence_truncated"] = len(evidence) > 20
    for item in data["evidence"]:
        if isinstance(item.get("excerpt"), str):
            item["excerpt"] = item["excerpt"][:2000]
    return data


@mcp.tool()
async def add_run_hint(run_id: str, text: str,
                       action: Literal["note", "focus", "add_seed", "skip_check",
                                       "deprioritize"] = "note",
                       target: str | None = None,
                       about_node_id: str | None = None) -> dict:
    """Guide a running scan through Vigilo's scoped, rate-limited hint API."""
    return await api.request("POST", f"/greybox/runs/{_id(run_id)}/hints",
                             body={"text": text, "action": action, "target": target,
                                   "about_node_id": _id(about_node_id)
                                   if about_node_id else None})


@mcp.tool()
async def list_run_hints(run_id: str) -> dict:
    """Check whether the planner addressed or rejected each analyst hint."""
    data = await api.request("GET", f"/greybox/runs/{_id(run_id)}/hints")
    items = data.get("items", [])
    data["items"] = items[-100:]
    data["mcp_truncated"] = len(items) > 100
    return data


@mcp.tool()
async def resume_greybox_run(run_id: str, confirm: bool,
                             max_requests: int | None = None,
                             max_duration_s: int | None = None) -> dict:
    """Resume a terminal run only after the user explicitly requests it."""
    if not confirm:
        raise ValueError("Explicit confirmation is required to resume a run")
    return await api.request("POST", f"/greybox/runs/{_id(run_id)}/resume",
                             body={"max_requests": max_requests,
                                   "max_duration_s": max_duration_s})


@mcp.tool()
async def cancel_greybox_run(run_id: str, confirm: bool,
                             reason: str | None = None) -> dict:
    """Cancel an active run only after the user explicitly requests it."""
    if not confirm:
        raise ValueError("Explicit confirmation is required to cancel a run")
    return await api.request("POST", f"/greybox/runs/{_id(run_id)}/cancel",
                             body={"reason": reason})
