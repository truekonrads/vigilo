"""Bounded owner-evidenced authorization checks, never an ASVS determination.

Only ``ctx.owner_policy`` is trusted (the supervisor must resolve it from the
current accepted, run/snapshot-bound owner evidence). Params are references only.
Schema, with unknown keys rejected at every level::

  {"schema": "vigilo.asvs.verification/1", "method": "authz.policy",
   "disposable": true,                         # optional; required for writes
   "cases": [{
     "id": "case-1", "kind": "read",          # see KINDS
     "identity": "staff", "role": "staff", "operation": "read",
     "resource": "document-1", "tenant": "t1", "subject_tenant": "t2",
     "expected": "deny", "url": "/api/documents/1",
     "match": {"id": "document-1", "tenant_id": "t1"},
     "control": {"identity": "owner", "url": "/api/documents/1"}
   }]}

1..24 cases; all metadata labels are 1..80 ASCII identifier characters. URLs
are 1..2048 characters, HTTP(S), without userinfo, query or fragment. ``match``
has 1..8 top-level JSON fields and scalar non-null values (strings <=256 or
bool/int). It identifies a concrete resource, not a status code or body hash.
``read`` supports allow/deny, GET/read only, including public (anon) controls.
``field_read`` requires expected=deny and an additional ``field``: an exact,
nonempty protected value from the authorized control must recur in two subject
responses. ``hidden_write`` and ``cross_tenant_write`` require update/deny,
``field``, ``value``, ``method`` (PATCH only), and ``reset`` with exactly
{identity,url,method}. Body is generated as {field:value}; reset body uses the
independently read baseline, never caller assertions. Control/reset identities
must match and differ from the subject; all three URLs must address the same
resource. Cross-tenant cases additionally require different subject/target
tenant labels, both grounded in accepted owner evidence. No inferred roles.
Writes require scope.state_changing and resource_lifecycle=disposable_resettable
independently of the policy's disposable=true flag.

Top-level JSON objects only, <=64KiB. No arbitrary headers, scripts, credentials,
JSON paths, deletes, creates, GraphQL, or inferred operations. Results contain
only metadata, statuses and exchange references, never values or raw bodies.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

from src.greybox_web.netguard import (
    BudgetExhausted, RunCancelled, ScopeViolation, TransportFailure,
)
from src.greybox_web.tools import Evidence, FindingSpec, Observation, ToolContext, ToolResult

KINDS = ("read", "field_read", "hidden_write", "cross_tenant_write")
MAX_CASES = 24
_LABEL = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_COMMON = {"id", "kind", "identity", "role", "operation", "resource", "tenant",
           "subject_tenant", "expected", "url", "match", "control"}
_FAILURES = (ScopeViolation, TransportFailure, BudgetExhausted, RunCancelled)


def _scalar(value):
    return (type(value) in (bool, int) and len(str(value)) <= 256
            or isinstance(value, str) and 0 < len(value) <= 256)


def _url(base, value):
    if not isinstance(value, str) or not 0 < len(value) <= 2048:
        raise ValueError("url")
    url = urljoin(base, value)
    p = urlsplit(url)
    if (p.scheme not in ("http", "https") or not p.hostname or p.username
            or p.password or p.query or p.fragment or any(c in url for c in "\r\n\t{}")):
        raise ValueError("url")
    return url


def _case(raw, base):
    if not isinstance(raw, dict) or raw.get("kind") not in KINDS:
        raise ValueError("case_kind")
    kind = raw["kind"]
    extra = {"field"} if kind == "field_read" else (
        {"field", "value", "method", "reset"} if kind.endswith("write") else set())
    if set(raw) != _COMMON | extra:
        raise ValueError("case_keys")
    c = dict(raw)
    for key in ("id", "identity", "role", "resource", "tenant", "subject_tenant"):
        if not isinstance(c[key], str) or not _LABEL.fullmatch(c[key]):
            raise ValueError("case_metadata")
    if c["expected"] not in ("allow", "deny"):
        raise ValueError("expectation")
    if c["operation"] != ("update" if kind.endswith("write") else "read"):
        raise ValueError("operation")
    if kind != "read" and c["expected"] != "deny":
        raise ValueError("expectation")
    m = c["match"]
    if (not isinstance(m, dict) or not 1 <= len(m) <= 8 or any(
            not isinstance(k, str) or not _LABEL.fullmatch(k) or not _scalar(v)
            for k, v in m.items())):
        raise ValueError("resource_match")
    c["url"] = _url(base, c["url"])
    ctrl = c["control"]
    if (not isinstance(ctrl, dict) or set(ctrl) != {"identity", "url"}
            or not isinstance(ctrl["identity"], str) or not _LABEL.fullmatch(ctrl["identity"])):
        raise ValueError("control")
    c["control"] = dict(ctrl, url=_url(base, ctrl["url"]))
    if c["expected"] == "deny" and c["identity"] == ctrl["identity"]:
        raise ValueError("independent_control")
    if extra:
        if not isinstance(c["field"], str) or not _LABEL.fullmatch(c["field"]):
            raise ValueError("field")
        if c["field"] in m:
            raise ValueError("field_in_resource_match")
    if kind.endswith("write"):
        reset = c["reset"]
        if (not isinstance(reset, dict) or set(reset) != {"identity", "url", "method"}
                or reset["identity"] != ctrl["identity"]
                or reset["method"] != "PATCH"
                or c["method"] != "PATCH" or not _scalar(c["value"])):
            raise ValueError("reset_or_write")
        c["reset"] = dict(reset, url=_url(base, reset["url"]))
        if not c["url"] == c["control"]["url"] == c["reset"]["url"]:
            raise ValueError("same_resource_required")
        if kind == "cross_tenant_write" and c["tenant"] == c["subject_tenant"]:
            raise ValueError("cross_tenant_required")
    return c


def _document(response):
    if not 200 <= response.status < 300 or len((response.text or "").encode("utf-8")) > 65536:
        return None
    try:
        doc = json.loads(response.text)
    except (ValueError, TypeError):
        return None
    return doc if isinstance(doc, dict) else None


def _matches(doc, match):
    return doc is not None and all(
        k in doc and type(doc[k]) is type(v) and doc[k] == v for k, v in match.items())


async def run(ctx: ToolContext) -> ToolResult:
    """Execute only accepted owner cases through the existing guarded client."""
    observations, findings = [], []
    requests = 0

    def observe(index, facts, exchanges=()):
        facts = {"method": "authz.policy", "coverage": "partial",
                 "asvs_status": "unresolved", **facts}
        observations.append(Observation(
            key=f"authz.policy|case-{index}", label="Owner-policy authorization case",
            url=ctx.base_url, exchange_ids=list(exchanges), facts=facts))

    policy = getattr(ctx, "owner_policy", None)
    if (getattr(ctx, "owner_policy_error", None) or not isinstance(policy, dict)
            or set(policy) - {"schema", "method", "cases", "disposable"}
            or policy.get("schema") != "vigilo.asvs.verification/1"
            or policy.get("method") != "authz.policy"
            or "disposable" in policy and type(policy["disposable"]) is not bool
            or not isinstance(policy.get("cases"), list)
            or not 1 <= len(policy["cases"]) <= MAX_CASES):
        observe(0, {"outcome": "gap", "reason": "missing_or_invalid_owner_policy"})
        return ToolResult(summary="Authorization policy unavailable; coverage unresolved",
                          observations=observations, counts={"requests": 0, "gaps": 1})
    labels = {s["label"] for s in ctx.http.sessions()} | {"anon"}
    seen = set()
    stop_writes = False
    for index, raw in enumerate(policy["cases"], 1):
        try:
            c = _case(raw, ctx.base_url)
            if c["id"] in seen:
                raise ValueError("duplicate_case")
            seen.add(c["id"])
        except (ValueError, TypeError):
            observe(index, {"outcome": "gap", "reason": "invalid_case_schema"})
            continue
        facts = {k: c[k] for k in ("id", "kind", "identity", "role", "operation",
                                   "resource", "tenant", "subject_tenant", "expected")}
        facts.update(outcome="gap", reason="untested", cleanup="not_needed")
        exchanges, steps = [], []
        write = c["kind"].endswith("write")
        required = {c["identity"], c["control"]["identity"]}
        urls = [c["url"], c["control"]["url"]]
        if write:
            urls.append(c["reset"]["url"])
        if not getattr(ctx.scope, "allow_auth_testing", False):
            facts["reason"] = "auth_testing_denied"
        elif not required <= labels:
            facts["reason"] = "missing_session"
        elif not all(ctx.http.in_scope(url) for url in urls):
            facts["reason"] = "scope_denied"
        elif write and (stop_writes or not getattr(ctx.scope, "state_changing", False)
                        or getattr(ctx.scope, "resource_lifecycle", None) != "disposable_resettable"
                        or policy.get("disposable") is not True):
            facts["reason"] = "write_safety_denied"
        else:
            async def request(phase, identity, url, method="GET", body=None):
                nonlocal requests
                requests += 1
                response = await ctx.http.request(
                    method, url, session=identity, follow=False,
                    body=json.dumps(body) if body is not None else None,
                    content_type="application/json" if body is not None else None,
                    state_changing=method != "GET")
                exchanges.extend(response.exchange_ids or [])
                steps.append({"phase": phase, "status": response.status})
                return response, _document(response)

            attempted = False
            baseline = None
            try:
                _, control = await request("control", c["control"]["identity"], c["control"]["url"])
                if not _matches(control, c["match"]):
                    facts["reason"] = "control_not_established"
                elif write:
                    field = c["field"]
                    if field not in control or not _scalar(control[field]) or (
                            type(control[field]) is type(c["value"]) and control[field] == c["value"]):
                        facts["reason"] = "baseline_not_established"
                    else:
                        baseline = control[field]
                        attempted = True  # even transport failure may have mutated the object
                        await request("candidate", c["identity"], c["url"], c["method"],
                                      {field: c["value"]})
                        _, after = await request("readback", c["control"]["identity"], c["control"]["url"])
                        if not _matches(after, c["match"]) or field not in after:
                            facts["reason"] = "readback_not_established"
                        elif type(after[field]) is type(c["value"]) and after[field] == c["value"]:
                            facts.update(outcome="proven_violation", reason="forbidden_mutation_read_back")
                        elif type(after[field]) is type(baseline) and after[field] == baseline:
                            facts.update(outcome="observed_enforcement", reason="baseline_unchanged")
                        else:
                            facts["reason"] = "unexpected_readback"
                else:
                    response, doc = await request("candidate", c["identity"], c["url"])
                    field = c.get("field")
                    if field and (field not in control or not _scalar(control[field])):
                        facts["reason"] = "protected_field_control_missing"
                    elif c["expected"] == "allow":
                        facts.update(outcome="observed_control" if _matches(doc, c["match"]) else "gap",
                                     reason="authorized_or_public_control" if _matches(doc, c["match"])
                                     else "expected_access_not_established")
                    else:
                        exposed = _matches(doc, c["match"]) and (not field or (
                            field in doc and type(doc[field]) is type(control[field])
                            and doc[field] == control[field]))
                        if exposed:
                            _, again = await request("verification", c["identity"], c["url"])
                            proven = _matches(again, c["match"]) and (not field or (
                                field in again and type(again[field]) is type(control[field])
                                and again[field] == control[field]))
                            facts.update(outcome="proven_violation" if proven else "gap",
                                         reason="forbidden_read_reproduced" if proven else "not_reproduced")
                        elif response.status in (401, 403, 404) or (
                                field and _matches(doc, c["match"]) and field not in doc):
                            facts.update(outcome="observed_enforcement", reason="access_or_field_withheld")
                        else:
                            facts["reason"] = "response_not_conclusive"
            except _FAILURES:
                facts.update(outcome="gap", reason="guard_or_transport_interrupted")
            finally:
                if attempted:
                    facts["cleanup"] = "failed"
                    try:
                        reset = c["reset"]
                        await request("reset", reset["identity"], reset["url"], reset["method"],
                                      {c["field"]: baseline})
                        _, restored = await request("reset_readback", c["control"]["identity"],
                                                    c["control"]["url"])
                        if (_matches(restored, c["match"]) and c["field"] in restored
                                and type(restored[c["field"]]) is type(baseline)
                                and restored[c["field"]] == baseline):
                            facts["cleanup"] = "restored"
                    except _FAILURES:
                        pass
                    if facts["cleanup"] == "failed":
                        stop_writes = True
        facts["steps"] = steps
        if facts["outcome"] == "proven_violation":
            findings.append(FindingSpec(
                check_id="authz.policy", detail=c["id"], title="Owner authorization policy violated",
                severity="high", confidence="high", url=c["url"],
                method=c.get("method", "GET"), cwe="CWE-863", finding_class="vulnerability",
                description="Accepted owner deny expectation contradicted by reproduced concrete "
                            "resource access or independent mutation readback. Partial method evidence "
                            "only; not an ASVS requirement determination.",
                observation_key=f"authz.policy|case-{index}",
                evidence=[Evidence(role="baseline" if i == 0 else "proof", exchange_id=xid,
                                   excerpt="Owner-policy case exchange; values withheld")
                          for i, xid in enumerate(exchanges)]))
        observe(index, facts, exchanges)
    gaps = sum(o.facts["outcome"] == "gap" for o in observations)
    cleanup = sum(o.facts.get("cleanup") == "failed" for o in observations)
    return ToolResult(summary=f"Authorization policy: {len(findings)} proven violations, "
                      f"{gaps} case gaps, {cleanup} cleanup failures; ASVS unresolved",
                      observations=observations, findings=findings,
                      counts={"requests": requests, "cases": len(observations), "gaps": gaps,
                              "proven_violations": len(findings), "cleanup_failures": cleanup})
