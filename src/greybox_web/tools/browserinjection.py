"""Fixed inert DOM/stored execution markers, not arbitrary owner JavaScript.

Guarded route fulfillment can demonstrate this narrow JavaScript effect, not
native cross-origin, cookie, HTTPS or CSP enforcement. All cases remain partial
evidence. Stored writes require disposable scope and independently checked reset.
"""
from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import replace
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from src.greybox_web.tools import Observation, ToolContext, ToolResult, browser

METHOD = "browser.injection_policy"
SCHEMA = "vigilo.asvs.verification/1"
COMMON = {"id", "kind", "session", "target_url", "control_url", "sink_selector", "disposable"}
EXTRA = {"dom": {"source", "parameter"},
         "stored": {"read_url", "write_url", "field", "match"}}


class Gap(ValueError):
    """A bounded public limitation, without target values or browser errors."""


def _need(condition, reason):
    if not condition:
        raise Gap(reason)


def _text(value, limit):
    return isinstance(value, str) and 0 < len(value) <= limit


def _validate(ctx, c):
    _need(isinstance(c, dict) and c.get("kind") in EXTRA, "unsupported case kind")
    kind = c["kind"]
    keys = COMMON | EXTRA[kind]
    _need(set(c) == keys, "missing or unknown case fields")
    _need(_text(c["id"], 64) and _text(c["sink_selector"], 200), "bounded id and sink required")
    _need(_text(c["session"], 100), "explicit session required")
    _need(c["disposable"] is True and ctx.scope.resource_lifecycle == "disposable_resettable",
          "explicit disposable environment required")
    urls = [c[k] for k in keys if k.endswith("_url")]
    for url in urls:
        _need(_text(url, 1000), "bounded URL required")
        p = urlsplit(url)
        _need(p.scheme == "http" and p.hostname and not p.username and not p.password
              and not p.fragment and ctx.scope.check_url(url).allowed,
              "URL outside authorized HTTP scope; HTTPS unsupported")
        _need(browser._same_origin(url, c["target_url"]), "same-origin controls required")
    _need(len(set(urls)) == len(urls), "independent control and record URLs required")
    if kind == "dom":
        _need(c["source"] in {"query", "fragment"} and _text(c["parameter"], 100),
              "unsupported DOM source or missing parameter")
    else:
        _need(ctx.scope.state_changing, "stored write activity not authorized")
        match = c["match"]
        _need(isinstance(match, dict) and 0 < len(match) <= 4 and all(
            _text(k, 100) and type(v) in (str, int) and len(str(v)) <= 200
            for k, v in match.items()), "bounded independent record identity required")
        _need(_text(c["field"], 100) and c["field"] not in match,
              "editable field must not replace record identity")
    # A policy cannot invent an identity or fall back to the caller's session.
    browser._identity(replace(ctx, params={"session": c["session"]}))
    return kind


def _dom_url(url, c, payload):
    p = urlsplit(url)
    if c["source"] == "fragment":
        return urlunsplit(p._replace(fragment=quote(payload, safe="")))
    query = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
             if k != c["parameter"]]
    return urlunsplit(p._replace(query=urlencode([*query, (c["parameter"], payload)])))


async def _read(ctx, c, facts):
    r = await ctx.http.request("GET", c["read_url"], session=c["session"], follow=False)
    facts["exchange_ids"].extend(r.exchange_ids or [])
    _need(r.status == 200 and not r.truncated, "independent record read unavailable")
    try:
        data = json.loads(r.body)
    except (ValueError, TypeError):
        raise Gap("record JSON unavailable") from None
    _need(isinstance(data, dict) and all(type(data.get(k)) is type(v) and data[k] == v
          for k, v in c["match"].items()), "record identity not established")
    value = data.get(c["field"])
    _need(isinstance(value, str) and len(value) <= 2000, "bounded string record required")
    return value


async def _write(ctx, c, value, facts):
    r = await ctx.http.request("PATCH", c["write_url"], session=c["session"], follow=False,
        headers=[("Content-Type", "application/json")],
        body=json.dumps({c["field"]: value}).encode(), state_changing=True)
    facts["exchange_ids"].extend(r.exchange_ids or [])
    _need(200 <= r.status < 300 and not r.truncated, "record write unavailable")


async def _view(ctx, c, url, token, facts):
    call = browser._Call()
    page, identity = await browser._page(ctx, call)
    try:
        response = await page.goto(url, wait_until="domcontentloaded", timeout=5000)
        _need(response is not None and response.status == 200, "browser document unavailable")
        _need(browser._same_origin(page.url, url), "redirect changed declared HTTP origin")
        await page.wait_for_timeout(200)
        sink = page.locator(c["sink_selector"])
        _need(await sink.count() == 1, "unique declared sink not found")
        result = await sink.evaluate("""(el, token) => ({
          marker_in_sink: el.innerHTML.includes(token) || el.textContent.includes(token),
          execution_observed: [el, ...el.querySelectorAll('svg')].some(
            node => node.dataset.vigiloProof === token)
        })""", token)
        _need(not call.blocked and not call.websockets and call.budget_error is None,
              "guarded browser interruption or unsupported network behavior")
        return result
    finally:
        # No target timers remain alive when the independent reset begins.
        await browser._close_page(page, ctx, identity)
        facts["exchange_ids"].extend(call.exchange_ids)


async def _execute(ctx, c, facts):
    token = "vigilo_" + secrets.token_hex(12)
    # The only executable probe marks its own SVG node. No callback,
    # exfiltration, owner code, external resource or arbitrary JS expression.
    payload = '<svg onload="this.dataset.vigiloProof=\'' + token + '\'"></svg>'
    baseline = None
    attempted_write = False
    try:
        if c["kind"] == "stored":
            baseline = await _read(ctx, c, facts)
            attempted_write = True
            await _write(ctx, c, payload, facts)
            _need(await _read(ctx, c, facts) == payload, "stored marker readback unavailable")
            facts["stored_readback_verified"] = True
        control_url, target_url = c["control_url"], c["target_url"]
        if c["kind"] == "dom":
            control_url = _dom_url(control_url, c, payload)
            target_url = _dom_url(target_url, c, payload)
        facts["control"] = await _view(ctx, c, control_url, token, facts)
        _need(facts["control"]["marker_in_sink"] and not facts["control"]["execution_observed"],
              "independent non-executing control unavailable")
        facts["target"] = await _view(ctx, c, target_url, token, facts)
        _need(facts["target"]["marker_in_sink"], "marker not observed at declared target sink")
        facts["outcome"] = ("execution_observed" if facts["target"]["execution_observed"]
                            else "no_execution_observed")
    finally:
        if attempted_write:
            facts["reset_verified"] = False
            try:
                await _write(ctx, c, baseline, facts)
                _need(await _read(ctx, c, facts) == baseline, "independent reset verification failed")
                facts["reset_verified"] = True
            except Exception:
                facts.update(outcome="unresolved", gap="reset unverified; manual cleanup required")


async def run(ctx: ToolContext) -> ToolResult:
    rows = []
    policy = ctx.owner_policy
    if not (not ctx.owner_policy_error and isinstance(policy, dict)
            and set(policy) == {"schema", "method", "cases"}
            and policy.get("schema") == SCHEMA and policy.get("method") == METHOD
            and isinstance(policy.get("cases"), list) and 0 < len(policy["cases"]) <= 8):
        rows.append({"outcome": "unresolved", "gap": "accepted bounded owner policy unavailable"})
    else:
        stopped = False
        for index, c in enumerate(policy["cases"]):
            row = {"case": index, "outcome": "unresolved", "exchange_ids": []}
            if stopped:
                row["gap"] = "previous experiment interrupted or reset unverified; further cases stopped"
            else:
                try:
                    row["kind"] = _validate(ctx, c)
                    _need(browser.available(), "browser capability unavailable")
                    case_ctx = replace(ctx, params={"session": c["session"]})
                    async with asyncio.timeout(20):
                        await _execute(case_ctx, c, row)
                except Gap as exc:
                    row.update(outcome="unresolved", gap=str(exc))
                except Exception:
                    row.update(outcome="unresolved", gap="browser experiment unavailable or interrupted")
                    stopped = True
                stopped = stopped or row.get("reset_verified") is False
            rows.append(row)
    facts = {"schema": SCHEMA, "method": METHOD, "cases": rows,
             "requirement_verdict": "not_assessed", "coverage": "partial",
             "transport": "guarded_route_fulfillment",
             "restrictions": ["HTTP disposable environments only; HTTPS unsupported",
                "no native CORS, cookie or CSP enforcement claim",
                "one fixed SVG event marker at declared sink; other vectors and delayed effects untested",
                "absence of this marker's execution is not a sanitization or ASVS pass",
                "cleanup cannot bypass cancellation, scope or exhausted transport budget"]}
    return ToolResult(summary=f"{METHOD}: {len(rows)} inert case observations; no ASVS pass",
        counts={"cases": len(rows), "unresolved": sum(r["outcome"] == "unresolved" for r in rows)},
        observations=[Observation(key=METHOD, label="Bounded DOM and stored execution effects",
            facts=facts, exchange_ids=list(dict.fromkeys(
                i for r in rows for i in r.get("exchange_ids", []))))])
