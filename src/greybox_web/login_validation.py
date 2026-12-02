"""Bounded, ephemeral login checks for a grey-box target.

Each account gets its own guarded client and browser context. No run, traffic,
session token, finding or model call is persisted. The caller supplies only
owner-validated account secrets and a scope-checked start URL.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import replace
from typing import Any, Callable
from urllib.parse import urlsplit

from src.greybox_web import authboundary, redaction
from src.greybox_web.netguard import (
    Budget, GuardedHttpClient, NetPolicy, NullRecorder, ScopeViolation,
    TransportFailure,
)
from src.greybox_web.schemas import AccountLoginValidation
from src.greybox_web.scope import ScopePolicy
from src.greybox_web.tools import ToolContext, auth, browser

MAX_REQUESTS_PER_ACCOUNT = 180
MAX_SECONDS_PER_ACCOUNT = 45


async def _anonymous_denied(client: GuardedHttpClient, url: str,
                            base_url: str) -> bool:
    """A named 2xx only proves protected access when anonymous is refused."""
    try:
        answer = await client.bind("auth.probe").get(url, session="anon", follow=True)
    except (ScopeViolation, TransportFailure):
        return False
    boundary = authboundary.detect(
        requested_url=url, final_url=answer.url, chain=answer.hops,
        status=answer.status, base_host=urlsplit(base_url).hostname)
    return boundary.blocked or answer.status in (401, 403)


async def _verified_candidate(client: GuardedHttpClient, urls: list[str],
                              base_url: str) -> bool:
    for url in urls[:3]:
        if await _anonymous_denied(client, url, base_url):
            return True
    return False


async def check_account(*, base_url: str, login_url: str, scope: ScopePolicy,
                        limits: dict[str, Any], label: str, secret: dict[str, Any],
                        success_url: str | None = None,
                        success_text_regex: str | None = None,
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
            final_host = next((o.facts.get("final_host")
                               for o in result.observations
                               if isinstance(o.facts, dict) and o.facts.get("final_host")),
                              None)
            candidates = [u for o in result.observations
                          if isinstance(o.facts, dict)
                          for u in o.facts.get("successful_app_urls", [])]
            application_verified = await _verified_candidate(
                client, candidates, base_url)
            success_url_reached = None
            success_text_matched = None
            probe_detail = None
            if established and success_url:
                if progress:
                    progress("probing", "Checking the successful login URL")
                visit = await asyncio.wait_for(browser.visit(replace(
                    ctx, http=client.bind("browser.visit"),
                    params={"url": success_url, "session": label, "wait_ms": 1500,
                            "timeout_s": 15,
                            **({"expected_text_regex": success_text_regex}
                               if success_text_regex else {})})), timeout=20)
                facts = visit.observations[0].facts if visit.observations else {}
                if success_text_regex:
                    success_text_matched = facts.get("expected_text_matched") is True
                final = urlsplit(str(facts.get("final_url") or ""))
                expected = urlsplit(success_url)
                at_page = (final.scheme == expected.scheme and
                           final.netloc == expected.netloc and
                           final.path == expected.path)
                denied_api = any(p.data.get("api") and any(
                    status in (401, 403) for status in p.data.get("status_codes", []))
                    for p in visit.pages)
                good_api_urls = [p.url for p in visit.pages
                    if p.data.get("api") and
                    not authboundary.looks_like_identity_provider(p.url) and
                    not urlsplit(p.url).query and
                    "GET" in p.data.get("methods", ["GET"]) and any(
                    200 <= status < 300 for status in p.data.get("status_codes", []))]
                page_ok = any(p.url == success_url and p.status == 200
                              for p in visit.pages)
                success_url_reached = bool(at_page and page_ok and
                                           not facts.get("auth") and
                                           not facts.get("error") and not denied_api)
                if success_url_reached and not application_verified:
                    application_verified = await _verified_candidate(
                        client, good_api_urls, base_url)
                if success_url_reached and not application_verified:
                    # For a server-rendered page, the anonymous answer tells us
                    # whether a 200 really means the named session was accepted.
                    application_verified = await _anonymous_denied(
                        client, success_url, base_url)
                probe_detail = (
                    "Expected page text was not found"
                    if success_url_reached and success_text_matched is False else
                    "Successful login URL accepted this session"
                    if success_url_reached and application_verified else
                    "Page reached, but authenticated access was not verified"
                    if success_url_reached else
                    "Successful login URL did not accept this session")
        except TimeoutError:
            established, detail, final_host = False, "Login check timed out", None
            application_verified, success_url_reached = False, None
            success_text_matched, probe_detail = None, None
        except Exception as exc:  # noqa: BLE001 — report a bounded, secret-free failure
            established, detail, final_host = (
                False, f"Login check could not complete ({type(exc).__name__})", None)
            application_verified, success_url_reached = False, None
            success_text_matched, probe_detail = None, None
        return AccountLoginValidation(
            label=label, established=established, detail=detail[:300],
            requests=client.budget.used, elapsed_ms=int((time.monotonic() - started) * 1000),
            final_host=final_host, application_verified=application_verified,
            success_url_reached=success_url_reached,
            success_text_matched=success_text_matched, probe_detail=probe_detail)
    finally:
        await browser.close_run(run_key)
        await client.aclose()
