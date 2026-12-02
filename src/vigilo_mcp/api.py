"""Call Vigilo's public API as a local, explicitly selected platform user.

The process is meant to run via ``docker exec -i`` in the API container. Anyone
who can do that already has access to its database and signing key; we still use
normal bearer authentication and API routes so every operation keeps Vigilo's
per-user ACL, validation, audit events and run lifecycle rules.
"""
from __future__ import annotations

import os
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select

from src.greybox_web.api.graph import _work_order_out
from src.greybox_web.models import GreyboxAgent, GreyboxAsset, GreyboxWorkOrder
from src.webapi.auth.backend import get_jwt_strategy
from src.webapi.db import _session_maker
from src.webapi.models import ROLE_ADMIN, User
from src.webapi.settings import get_settings


class VigiloAPIError(RuntimeError):
    """A concise error safe to return to an MCP caller."""


def _api_base_url() -> str:
    value = os.getenv("VIGILO_MCP_API_URL") or \
        f"http://127.0.0.1:{get_settings().api_port}"
    parsed = urlsplit(value)
    if (parsed.scheme != "http" or
            parsed.hostname not in {"127.0.0.1", "localhost", "api", "vigilo-api"} or
            parsed.username or parsed.password or parsed.path not in ("", "/") or
            parsed.query or parsed.fragment):
        raise VigiloAPIError("VIGILO_MCP_API_URL must be the local Vigilo API")
    return value.rstrip("/")


async def local_user_token() -> str:
    """Mint a short-lived token for one active user; never print or persist it."""
    email = (os.getenv("VIGILO_MCP_USER_EMAIL")
             or os.getenv("VIGILO_FIRST_ADMIN_EMAIL") or "").strip()
    async with _session_maker()() as session:
        if email:
            users = list((await session.scalars(
                select(User).where(User.email == email, User.is_active.is_(True))
            )).all())
            if len(users) != 1:
                raise VigiloAPIError("VIGILO_MCP_USER_EMAIL does not identify an active user")
        else:
            users = list((await session.scalars(
                select(User).where(User.role == ROLE_ADMIN,
                                   User.is_active.is_(True)).limit(2)
            )).all())
            if len(users) != 1:
                raise VigiloAPIError(
                    "Set VIGILO_MCP_USER_EMAIL to select an active Vigilo user")
        return await get_jwt_strategy().write_token(users[0])


class VigiloAPI:
    def __init__(self, *, base_url: str | None = None,
                 token_provider=local_user_token) -> None:
        # Only the local API or its Compose service DNS name is allowed. A caller
        # cannot turn the token into a general-purpose HTTP/SSRF tool.
        self.base_url = base_url if base_url is not None else _api_base_url()
        self.token_provider = token_provider

    async def request(self, method: str, path: str, *, params: dict | None = None,
                      body: dict | None = None) -> dict[str, Any]:
        token = await self.token_provider()
        try:
            async with httpx.AsyncClient(base_url=self.base_url, timeout=20.0,
                                         trust_env=False) as client:
                response = await client.request(
                    method, path,
                    params={k: v for k, v in (params or {}).items() if v is not None},
                    json=body if body is not None else None,
                    headers={"Authorization": f"Bearer {token}"})
        except httpx.RequestError as exc:
            raise VigiloAPIError(f"Vigilo API unavailable: {type(exc).__name__}") from exc
        if response.is_error:
            try:
                detail = response.json().get("detail", "request failed")
            except (ValueError, AttributeError):
                detail = "request failed"
            if not isinstance(detail, str):
                detail = "request failed"
            raise VigiloAPIError(f"Vigilo API {response.status_code}: {detail[:300]}")
        try:
            data = response.json()
        except ValueError as exc:
            raise VigiloAPIError("Vigilo API returned non-JSON data") from exc
        if not isinstance(data, dict):
            raise VigiloAPIError("Vigilo API returned an unexpected response")
        return data

    async def work_orders(self, run_id: str, *, status: str | None = None,
                          tool: str | None = None, before_seq: int | None = None,
                          limit: int = 50) -> dict[str, Any]:
        """Read work orders after the normal API has enforced run access.

        The graph API exposes work orders only inside graph pages. A direct,
        bounded query is needed to inspect the latest queue in a long run.
        """
        if before_seq is not None and before_seq < 0:
            raise ValueError("before_seq must be non-negative")
        rid = uuid.UUID(run_id)
        await self.request("GET", f"/greybox/runs/{run_id}")
        async with _session_maker()() as session:
            stmt = select(GreyboxWorkOrder).where(GreyboxWorkOrder.run_id == rid)
            if status:
                wanted = [s.strip() for s in status.split(",") if s.strip()]
                if wanted:
                    stmt = stmt.where(GreyboxWorkOrder.status.in_(wanted))
            if tool:
                stmt = stmt.where(GreyboxWorkOrder.tool == tool)
            if before_seq is not None:
                stmt = stmt.where(GreyboxWorkOrder.created_seq < before_seq)
            rows = list((await session.scalars(
                stmt.order_by(GreyboxWorkOrder.created_seq.desc(),
                              GreyboxWorkOrder.id.desc()).limit(limit + 1)
            )).all())
            more = len(rows) > limit
            rows = rows[:limit]
            agents = {a.id: a for a in (await session.scalars(
                select(GreyboxAgent).where(GreyboxAgent.run_id == rid)
            )).all()}
            asset_ids = {w.asset_id for w in rows if w.asset_id}
            assets = {a.id: a for a in (await session.scalars(
                select(GreyboxAsset).where(GreyboxAsset.run_id == rid,
                                          GreyboxAsset.id.in_(asset_ids))
            )).all()} if asset_ids else {}
            return {
                "items": [_work_order_out(w, agents, assets).model_dump(mode="json")
                          for w in rows],
                "next_before_seq": int(rows[-1].created_seq) if more and rows else None,
            }
