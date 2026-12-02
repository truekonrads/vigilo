"""Bounded, ephemeral login checks for a grey-box target.

Each account gets its own guarded client and browser context. No run, traffic,
session token, finding or model call is persisted. The caller supplies only
owner-validated account secrets and a scope-checked start URL.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Callable

from src.greybox_web import redaction
from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy, NullRecorder
from src.greybox_web.schemas import AccountLoginValidation
from src.greybox_web.scope import ScopePolicy
from src.greybox_web.tools import ToolContext, auth, browser

MAX_REQUESTS_PER_ACCOUNT = 180
MAX_SECONDS_PER_ACCOUNT = 45


async def check_account(*, base_url: str, login_url: str, scope: ScopePolicy,
                        limits: dict[str, Any], label: str, secret: dict[str, Any],
                        proxy: Any = None,
                        progress: Callable[[str, str], None] | None = None
                        ) -> AccountLoginValidation:
    """Try one operator account once, with the same tool used by an assessment."""
    started = time.monotonic()
    run_key = uuid.uuid4()
    client = GuardedHttpClient(
        scope=scope, budget=Budget(MAX_REQUESTS_PER_ACCOUNT,
                                    MAX_SECONDS_PER_ACCOUNT),
        policy=NetPolicy.from_settings(), recorder=NullRecorder(),
        max_concurrency=min(int(limits.get("max_concurrency", 4)), 2),
        rate_limit_rps=min(float(limits.get("rate_limit_rps", 10)), 10),
        request_timeout_s=min(float(limits.get("request_timeout_s", 10)), 10),
        egress_proxy=proxy)
    # The optional screen takes precedence over a credential's stored default.
    account = {**secret, "login_url": login_url}
    ctx = ToolContext(http=client.bind("auth.login"), base_url=base_url,
                      scope=scope, limits=limits,
                      params={"url": login_url, "account": label}, run_id=run_key,
                      account_credentials=lambda requested: account
                      if requested == label else None,
                      progress=progress)
    try:
        try:
            result = await asyncio.wait_for(auth.login(ctx),
                                            timeout=MAX_SECONDS_PER_ACCOUNT)
            established = result.counts.get("established") == 1
            detail = redaction.text(result.summary) or "Login check completed"
            requests = int(result.counts.get("requests", client.budget.used))
            final_host = next((o.facts.get("final_host")
                               for o in result.observations
                               if isinstance(o.facts, dict) and o.facts.get("final_host")),
                              None)
        except TimeoutError:
            established, detail, requests, final_host = (
                False, "Login check timed out", client.budget.used, None)
        except Exception as exc:  # noqa: BLE001 — report a bounded, secret-free failure
            established, detail, requests, final_host = (
                False, f"Login check could not complete ({type(exc).__name__})",
                client.budget.used, None)
        return AccountLoginValidation(
            label=label, established=established, detail=detail[:300],
            requests=requests, elapsed_ms=int((time.monotonic() - started) * 1000),
            final_host=final_host)
    finally:
        await browser.close_run(run_key)
        await client.aclose()
