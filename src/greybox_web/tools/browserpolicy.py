"""Owner-declared, bounded browser effects; never an ASVS requirement verdict.

Only ``ctx.owner_policy`` is configuration. Its envelope is
``{schema: 'vigilo.asvs.verification/1', method: 'browser.policy', cases: [...]}``.
Cases have ``id``, ``kind``, ``session``, ``target_url``, ``purpose`` and, for
writes, ``disposable: true``. Kinds: form, preflight, cors_read, postmessage,
storage_logout. No script, expressions, arbitrary headers or regular expressions
are accepted. See _validate for the deliberately small declarative grammar.

The existing browser guard remains the only transport. In particular we do not
replace it to manufacture SameSite or credential behavior. Cookie seeding from a
plain Cookie header loses attributes, and bearer sessions are injected by the
guard independently of Chromium: both make authenticated browser claims unsafe.
Those cases stay unresolved. An identity with browser-acquired cookies and no
plain-header seed or guard-injected Authorization can exercise cookie semantics.
Ordinary route fulfillment bypasses native CORS/preflight. These experiments use
a bounded HTTP-only loopback forward proxy instead, with every upstream request
still guarded. HTTPS is explicitly unsupported (no MITM); Chromium itself enforces
CORS/preflight. Ordinary browser tools retain the original fail-closed transport.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from urllib.parse import urlsplit

from src.greybox_web.tools import Observation, ToolContext, ToolResult
from src.greybox_web.tools import browser
from src.greybox_web.browser_transport import NativeExperiment

SCHEMA = "vigilo.asvs.verification/1"
METHOD = "browser.policy"
MAX_CASES = 8
KINDS = {"form", "preflight", "cors_read", "postmessage", "storage_logout"}
COMMON = {"id", "kind", "session", "target_url", "purpose", "disposable"}
EFFECT = {"read_url", "reset_url", "field", "baseline", "changed"}
EXTRA = {
    "form": {"origin_url", "fields"},
    "preflight": {"origin_url", "payload"},
    "cors_read": {"origin_url", "control_url", "field", "expected"},
    "postmessage": {"origin_url", "control_url", "message"},
    "storage_logout": {"logout_selector", "items"},
}


class Gap(ValueError):
    """A deliberately value-free, public coverage limitation."""


def _need(ok, reason):
    if not ok:
        raise Gap(reason)


def _text(value, limit=200):
    return isinstance(value, str) and 0 < len(value) <= limit


def _scalar(value):
    return value is None or type(value) in (bool, int, str) and len(str(value)) <= 200


def _validate(ctx, c):
    _need(isinstance(c, dict), "case must be an object")
    kind = c.get("kind")
    _need(isinstance(kind, str) and kind in KINDS, "unsupported case kind")
    write = kind != "cors_read"
    keys = COMMON | EXTRA[kind] | (EFFECT if write else set())
    _need(not set(c) - keys, "unknown case fields")
    _need(_text(c.get("id"), 64), "missing bounded case id")
    _need(c.get("purpose") == ("sensitive" if kind in {"cors_read", "storage_logout"}
                              else "state_change"), "unknown owner-classified data purpose")
    _need(_text(c.get("session"), 100), "explicit session required")
    for key in ("target_url", "origin_url", "control_url", "read_url", "reset_url"):
        if key not in keys:
            continue
        url = c.get(key)
        _need(_text(url, 1000), "missing bounded URL or independent reset/control")
        p = urlsplit(url)
        _need(p.scheme in {"http", "https"} and p.hostname and not p.username
              and not p.password and not p.fragment and ctx.scope.check_url(url).allowed,
              "URL not already scope-authorized")
        _need(p.scheme == "http", "native browser policy HTTPS unsupported; no TLS interception")
    _need(ctx.scope.resource_lifecycle == "disposable_resettable",
          "native HTTP experiment requires an authorized disposable environment")
    if kind != "storage_logout":
        _need(not browser._same_origin(c["origin_url"], c["target_url"]),
              "distinct authorized second origin required")
    if kind == "postmessage":
        _need(browser._same_origin(c["control_url"], c["target_url"]),
              "same-origin positive controller required")
    if write:
        _need(getattr(ctx.scope, "state_changing", False)
              and getattr(ctx.scope, "resource_lifecycle", None) == "disposable_resettable"
              and c.get("disposable") is True,
              "mutation requires activity opt-in, disposable lifecycle and owner disposable flag")
        _need(_text(c.get("field"), 100) and _scalar(c.get("baseline"))
              and _scalar(c.get("changed")) and "baseline" in c and "changed" in c
              and c["baseline"] != c["changed"], "independent bounded backend predicate required")
        _need(c["read_url"] not in {c["target_url"], c["reset_url"]},
              "backend reread must be independent")
    if kind == "cors_read":
        _need(_text(c.get("field"), 100) and "expected" in c and _scalar(c["expected"]),
              "bounded sensitive JSON predicate required")
        _need(browser._same_origin(c["control_url"], c["target_url"])
              and c["control_url"] != c["target_url"],
              "independent owner-declared CORS-denying control required")
    if kind == "form":
        fields = c.get("fields")
        _need(isinstance(fields, dict) and 0 < len(fields) <= 8
              and all(_text(k, 100) and isinstance(v, str) and len(v) <= 200
                      for k, v in fields.items()), "bounded simple form fields required")
    for key in ("payload", "message"):
        if key in EXTRA[kind]:
            _need(isinstance(c.get(key), dict) and len(json.dumps(c[key])) <= 1000,
                  "bounded declarative JSON required")
    if kind == "storage_logout":
        _need(_text(c.get("logout_selector"), 200), "logout selector required")
        items = c.get("items")
        _need(isinstance(items, list) and 0 < len(items) <= 12,
              "owner-classified sensitive items required")
        for item in items:
            _need(isinstance(item, dict) and set(item) == {"kind", "key", "purpose"}
                  and item.get("kind") in {"local", "session", "cache", "dom"}
                  and _text(item.get("key"), 200) and item.get("purpose") == "sensitive",
                  "unknown storage purpose or missing key/selector")
    return kind


async def _read(ctx, c, evidence):
    r = await ctx.http.request("GET", c["read_url"], session="anon", cookie="", follow=False)
    evidence.extend(r.exchange_ids or [])
    _need(r.status == 200 and not r.truncated, "backend reread unavailable")
    try:
        value = json.loads(r.body)[c["field"]]
    except (ValueError, KeyError, TypeError):
        raise Gap("backend predicate unavailable") from None
    _need(_scalar(value), "backend predicate not scalar")
    return value


async def _reset(ctx, c, evidence):
    r = await ctx.http.request("POST", c["reset_url"], body=b"", session="anon", cookie="",
                               follow=False, state_changing=True)
    evidence.extend(r.exchange_ids or [])
    _need(200 <= r.status < 300, "reset request failed")
    _need(await _read(ctx, c, evidence) == c["baseline"], "independent reset verification failed")


async def _auth_restriction(ctx):
    identity, seed, _ = browser._identity(ctx)
    label = identity
    metadata = next((s for s in ctx.http.sessions() if s.get("label") == label), {})
    _need(not metadata.get("authorization"),
          "guard-injected Authorization cannot prove browser credentials")
    # A remembered jar can itself originate from the lossy plain-header seed.
    # Until provenance is carried by the shared browser, only browser-acquired
    # cookies in an identity without such a seed can establish these semantics.
    _need(not seed,
          "plain Cookie seed has unknown SameSite attributes; browser-acquired identity required")


async def _fetch(page, url, c, credentials="include", preflight=False):
    return await page.evaluate("""async a => {
      try {
        const opts = {credentials:a.credentials};
        if(a.preflight) Object.assign(opts, {method:'POST',
          headers:{'Content-Type':'application/json','X-Vigilo-Probe':'1'},
          body:JSON.stringify(a.payload)});
        const r = await fetch(a.url, opts);
        if(a.preflight) return {readable:true};
        const j = await r.json();
        return {readable:r.ok && Object.hasOwn(j,a.field) && j[a.field] === a.expected};
      } catch (_) { return {readable:false}; }
    }""", {"url": url, "field": c.get("field"), "expected": c.get("expected"),
            "credentials": credentials, "preflight": preflight,
            "payload": c.get("payload")})


async def _effect(page, c):
    if c["kind"] == "form":
        await page.evaluate("""c => {
          const frame=document.createElement('iframe'); frame.name='vigilo-effect';
          document.body.append(frame);
          const f=document.createElement('form'); f.method='POST';
          f.action=c.target_url; f.target=frame.name;
          for (const [k,v] of Object.entries(c.fields)) {
            const i=document.createElement('input'); i.type='hidden';i.name=k;i.value=v;
            f.append(i);
          } document.body.append(f); f.submit();
        }""", c)
    elif c["kind"] == "preflight":
        await _fetch(page, c["target_url"], c, preflight=True)
    else:
        await page.evaluate("""async c => {
          const f=document.createElement('iframe'); f.src=c.target_url;
          const loaded=new Promise(r => { f.onload=r; setTimeout(r,1500); });
          document.body.append(f); await loaded;
          f.contentWindow.postMessage(c.message, new URL(c.target_url).origin);
        }""", c)
    await page.wait_for_timeout(300)


async def _presence(page, items):
    return await page.evaluate("""async items => Promise.all(items.map(async i => {
      if(i.kind==='local') return localStorage.getItem(i.key)!==null;
      if(i.kind==='session') return sessionStorage.getItem(i.key)!==null;
      if(i.kind==='cache') return !!(await caches.match(i.key));
      const el=document.querySelector(i.key); return !!el && !!el.textContent.trim();
    }))""", items)


async def _execute(ctx, c, kind):
    await _auth_restriction(ctx)
    call = browser._Call()
    allowed = {c["target_url"]: {"GET"}}
    for k in ("origin_url", "control_url"):
        if k in c:
            allowed.setdefault(c[k], set()).add("GET")
    if kind in {"form", "preflight", "postmessage"}:
        allowed[c["target_url"]].update({"POST", "OPTIONS"})
    if kind == "storage_logout":
        # Logout is clicked in the existing document. Its declared target URL is
        # the only permitted submission destination (including script GETs).
        allowed[c["target_url"]].add("POST")
    transport = NativeExperiment(ctx, call, allowed, mutation=kind != "cors_read")
    await transport.__aenter__()
    page = transport.page
    facts = {"exchange_ids": call.exchange_ids, "transport": "native_http_guarded_proxy"}
    evidence = call.exchange_ids
    write = kind != "cors_read"
    try:
        if write:
            await _reset(ctx, c, evidence)
        await page.goto(c["target_url"], wait_until="load")
        if kind == "cors_read":
            positive = (await _fetch(page, c["target_url"], c))["readable"]
            anonymous = (await _fetch(page, c["target_url"], c, "omit"))["readable"]
            _need(positive and not anonymous, "credentialed positive/anonymous read controls unavailable")
            _need((await _fetch(page, c["control_url"], c))["readable"],
                  "CORS-denying control must be readable same-origin")
            await page.goto(c["origin_url"], wait_until="load")
            effect = (await _fetch(page, c["target_url"], c))["readable"]
            anon_cross = (await _fetch(page, c["target_url"], c, "omit"))["readable"]
            _need(not anon_cross, "cross-origin read not credential-dependent")
            facts.update(credentialed_control=True, anonymous_control=False, readable=effect)
            denied_read = (await _fetch(page, c["control_url"], c))["readable"]
            facts["cors_denied_control_readable"] = denied_read
            _need(not denied_read,
                  "guarded Chromium fulfillment read CORS-denying control; CORS enforcement unproven")
        elif kind == "storage_logout":
            before = await _presence(page, c["items"])
            _need(all(before), "sensitive storage/DOM positive control missing")
            _need(await page.locator(c["logout_selector"]).count() == 1,
                  "unique logout selector required")
            await page.locator(c["logout_selector"]).click(timeout=3000)
            await page.wait_for_timeout(300)
            _need(await _read(ctx, c, evidence) == c["changed"], "logout backend effect not observed")
            after = await _presence(page, c["items"])
            effect = any(after)
            facts.update(present_before=before, retained_after=after,
                         server_session_invalidation="not_assessed",
                         stale_dom_distinct_from_server_session=True)
        else:
            control_url = c.get("control_url", c["target_url"])
            await page.goto(control_url, wait_until="load")
            await _effect(page, c)
            _need(await _read(ctx, c, evidence) == c["changed"], "same-origin positive effect control failed")
            await _reset(ctx, c, evidence)
            await page.goto(c["origin_url"], wait_until="load")
            start = len(call.requests)
            await _effect(page, c)
            state = await _read(ctx, c, evidence)
            _need(state in (c["baseline"], c["changed"]), "unexpected backend state")
            effect = state == c["changed"]
            facts.update(positive_control=True, backend_effect=effect)
            if kind == "preflight":
                options = any(r.get("method") == "OPTIONS" for r in call.requests[start:])
                facts["preflight_observed"] = options
                _need(options, "guarded Chromium routing did not expose preflight; no preflight enforcement claim")
        _need(not call.blocked, "undeclared or guard-blocked browser requests limit coverage")
        _need(call.budget_error is None, "browser budget interrupted case")
        facts["outcome"] = "violation_observed" if effect else "no_effect_observed"
        return facts
    except Gap as exc:
        facts.update(outcome="unresolved", gap=str(exc))
        return facts
    finally:
        try:
            # Stop timers/in-flight scripts before the final independent reset;
            # otherwise a late page request could undo a verified cleanup.
            await transport.__aexit__(None, None, None)
        finally:
            if write:
                try:
                    await _reset(ctx, c, evidence)
                    facts["reset_verified"] = True
                except Gap as exc:
                    facts.update(outcome="unresolved", gap=str(exc), reset_verified=False)


async def run(ctx: ToolContext) -> ToolResult:
    """Execute trusted owner cases only; arbitrary caller policy is never read."""
    rows = []
    policy = getattr(ctx, "owner_policy", None)
    if not (not getattr(ctx, "owner_policy_error", None)
            and isinstance(policy, dict) and policy.get("schema") == SCHEMA
            and policy.get("method") == METHOD and set(policy) == {"schema", "method", "cases"}
            and isinstance(policy.get("cases"), list) and 0 < len(policy["cases"]) <= MAX_CASES):
        rows.append({"outcome": "unresolved", "gap": "accepted bounded owner policy unavailable"})
    else:
        stopped = False
        for index, c in enumerate(policy["cases"]):
            row = {"case": index, "outcome": "unresolved"}
            if stopped:
                row["gap"] = "previous cleanup failed or was interrupted; further experiments stopped"
                rows.append(row)
                continue
            executing_write = False
            try:
                kind = _validate(ctx, c)
                row["kind"] = kind
                # Only the trusted case's session reaches the browser identity
                # helper; params cannot override owner configuration.
                case_ctx = replace(ctx, params={"session": c["session"]})
                async with asyncio.timeout(25):
                    executing_write = kind != "cors_read"
                    row.update(await _execute(case_ctx, c, kind))
                stopped = row.get("reset_verified") is False
            except Gap as exc:
                row["gap"] = str(exc)
                stopped = executing_write
            except Exception:
                # Never leak a selector, message, URL query, backend value or
                # browser error string (which may contain sensitive page text).
                row["gap"] = "browser case unavailable or interrupted; no security conclusion"
                stopped = executing_write
            rows.append(row)
    facts = {"schema": SCHEMA, "method": METHOD, "cases": rows,
             "requirement_verdict": "not_assessed",
             "restrictions": ["native HTTP Chromium via guarded loopback proxy; no raw upstream network",
                              "HTTPS unsupported; no CONNECT or TLS interception",
                              "no server session invalidation claim",
                              "CacheStorage only; HTTP cache, BFCache and history restoration not assessed",
                              "plain Cookie seeds and guard-injected bearer auth cannot establish browser auth semantics"]}
    return ToolResult(summary=f"browser.policy: {len(rows)} bounded case observations; no ASVS pass",
                      counts={"cases": len(rows), "unresolved": sum(r["outcome"] == "unresolved" for r in rows)},
                      observations=[Observation(key=METHOD, label="Bounded owner browser policy effects",
                                                facts=facts, exchange_ids=list(dict.fromkeys(
                                                    i for r in rows for i in r.get("exchange_ids", []))))])
