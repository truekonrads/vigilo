"""Bounded token experiments, not a JWT validator or an ASVS determination.

Only the supervisor's run-bound ``owner_policy`` is trusted. Its envelope is
{schema: 'vigilo.asvs.verification/1', method: 'token.policy', cases: [...]}.
There are 1..40 cases with unique ASCII ids. Each has an absolute queryless url,
identity (an existing bearer session), marker; optional
fixture={disposable: True, issuer_url, clock, variants: {case: session_label}}.
Fixture variants must already be issued into named sessions by a guarded local
fixture provisioner. This tool has no signing keys, issuance or key-fetch API.
The fixture's frozen clock makes exact NumericDate boundaries reproducible.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import secrets
from urllib.parse import urlsplit

from src.greybox_web import redaction
from src.greybox_web.netguard import ScopeViolation, TransportFailure
from src.greybox_web.tools import Observation, ToolContext, ToolResult

SCHEMA = "vigilo.asvs.verification/1"
METHOD = "token.policy"
MUTATIONS = ("unsigned", "invalid_signature")
FIXTURE_CASES = (
    "algorithm_confusion", "untrusted_jwk", "untrusted_jku", "untrusted_x5u",
    "unknown_kid", "expired", "expiry_boundary", "expiry_before_boundary",
    "not_before", "not_before_boundary", "after_not_before",
    "wrong_purpose", "wrong_audience", "wrong_issuer",
)
SUPPORTED_CASES = MUTATIONS + FIXTURE_CASES
POSITIVE_CONTROLS = {"expiry_before_boundary", "not_before_boundary", "after_not_before"}


def _decode(part: str):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _encode(value: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(
        value, separators=(",", ":"), sort_keys=True).encode()).decode().rstrip("=")


def _jwt(value: str):
    if not isinstance(value, str) or len(value) > 16384:
        raise ValueError("unsupported token")
    parts = value.split(".")
    if len(parts) != 3:
        raise ValueError("not a compact JWT")
    header, claims = _decode(parts[0]), _decode(parts[1])
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("non-object JWT")
    return parts, header, claims


def _credential(ctx, identity):
    # Trusted built-in only: broker.sessions deliberately exposes no credentials.
    # Do not make this capability available to generated tools or work orders.
    if not isinstance(identity, str) or identity in ("", "anon", "provided-cookie"):
        raise ValueError("named bearer session required")
    credential = ctx.http._client._resolve_session(identity) or {}
    authorization = credential.get("authorization") or ""
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token or credential.get("cookie"):
        raise ValueError("isolated bearer session required")
    redaction.register_secret(token)
    _jwt(token)
    return token


def _local(url):
    try:
        p = urlsplit(url)
        _ = p.port  # reject malformed ports before comparing origins
        return (p.scheme in ("http", "https") and not p.username and not p.password
                and not p.query and not p.fragment
                and ipaddress.ip_address(p.hostname).is_loopback)
    except (TypeError, ValueError):
        return False


def _origin(url):
    p = urlsplit(url)
    return p.scheme, p.hostname, p.port


def _variant_ok(case, baseline, candidate, clock, http, fixture_url):
    """Check experiment isolation, not cryptographic validity (fixture responsibility)."""
    _, bh, bc = _jwt(baseline)
    _, ch, cc = _jwt(candidate)
    claim = {
        "expired": "exp", "expiry_boundary": "exp", "expiry_before_boundary": "exp",
        "not_before": "nbf", "not_before_boundary": "nbf", "after_not_before": "nbf",
        "wrong_purpose": "purpose", "wrong_audience": "aud", "wrong_issuer": "iss",
    }.get(case)
    if claim:
        if claim == "iss" and isinstance(cc.get("iss"), str) and "://" in cc["iss"]:
            if (not _local(cc["iss"]) or _origin(cc["iss"]) != _origin(fixture_url)
                    or not http.in_scope(cc["iss"])):
                raise PermissionError("issuer outside approved local scope")
        if ch != bh or {k: v for k, v in bc.items() if k != claim} != {
                k: v for k, v in cc.items() if k != claim}:
            return False
        expected = {"expired": clock - 1, "expiry_boundary": clock,
                    "expiry_before_boundary": clock + 1, "not_before": clock + 1,
                    "not_before_boundary": clock, "after_not_before": clock - 1}
        return (type(cc.get(claim)) is int and cc[claim] == expected[case]) \
            if case in expected else claim in cc and cc[claim] != bc.get(claim)
    if bc != cc:
        return False
    if case == "algorithm_confusion":
        return (bh.get("alg") in ("RS256", "RS384", "RS512")
                and ch == {**bh, "alg": "HS256"})
    name = {"untrusted_jwk": "jwk", "untrusted_jku": "jku",
            "untrusted_x5u": "x5u", "unknown_kid": "kid"}[case]
    if ch != {**bh, name: ch.get(name)} or ch.get(name) == bh.get(name):
        return False
    if name in ("jku", "x5u"):
        # Never induce an out-of-scope key fetch by the target, either.
        if (not isinstance(ch[name], str) or not _local(ch[name])
                or _origin(ch[name]) != _origin(fixture_url) or not http.in_scope(ch[name])):
            raise PermissionError("key reference outside approved local scope")
    return bool(ch.get(name))


async def _run_case(ctx: ToolContext, policy: dict, case_id: str) -> ToolResult:
    cases = []
    ids = []
    url = policy["url"]

    def row(case, state, reason, **facts):
        cases.append({"policy_case": case_id, "case": case, "state": state,
                      "reason": reason, "whole_requirement_pass": False, **facts})

    def finish():
        envelope = {"schema": SCHEMA, "method": METHOD, "cases": cases,
                    "scope": "bounded protected-marker experiments; no whole-ASVS pass",
                    "unresolved": [
                        "Source/configuration review: algorithm allowlist, key provenance, "
                        "issuer trust, claim validation and token handling remain unverified."]}
        return ToolResult(
            summary="Token policy: bounded observations, not an ASVS compliance determination",
            counts={"cases": len(cases), "violations": sum(
                r["state"] == "violation" for r in cases)},
            observations=[Observation(key="token.policy|" + case_id,
                                      label="Token validation experiments",
                                      url=url, facts=envelope, exchange_ids=ids)])

    if not ctx.scope.allow_auth_testing:
        row("prerequisites", "unresolved", "auth scope and accepted owner policy required")
        return finish()
    marker = policy.get("marker")
    if (not isinstance(url, str) or not ctx.http.in_scope(url)
            or not isinstance(marker, str) or not marker or len(marker) > 200):
        row("prerequisites", "blocked", "scoped URL and protected marker required")
        return finish()
    try:
        baseline = _credential(ctx, policy.get("identity"))
        parts, header, claims = _jwt(baseline)
        if header.get("alg") in (None, "none") or not parts[2]:
            raise ValueError("signed baseline required")
        for name in ("jku", "x5u"):
            if name in header and (not isinstance(header[name], str) or not _local(header[name])
                    or _origin(header[name]) != _origin(url) or not ctx.http.in_scope(header[name])):
                row("prerequisites", "blocked", "baseline key reference outside approved local scope")
                return finish()
    except (ValueError, TypeError, binascii.Error, UnicodeError):
        row("prerequisites", "unresolved", "usable named compact signed bearer session required")
        return finish()

    async def probe(token):
        # The guard intentionally strips caller Authorization headers. Register
        # a short-lived named identity instead; never weaken that guard.
        label = "token-policy-" + secrets.token_hex(16) if token else "anon"
        while token and label in ctx.http._client._sessions:
            label = "token-policy-" + secrets.token_hex(16)
        if token:
            redaction.register_secret(token)  # BEFORE any request, recorder or echo
            ctx.http.establish_session(label, None, "Bearer " + token)
        try:
            response = await ctx.http.get(url, session=label, follow=False)
        finally:
            if token:
                ctx.http._client._sessions.pop(label, None)
                ctx.http._client._identity_changed()
        ids.extend(response.exchange_ids)
        access = None
        if not response.truncated:
            if response.status == 200 and marker in response.text:
                access = True
            elif response.status in (401, 403) and marker not in response.text:
                access = False
        return access, response.status

    try:
        anonymous, anon_status = await probe(None)
        valid, valid_status = await probe(baseline)
        row("baseline", "control_valid" if valid is True and anonymous is False else "unresolved",
            "valid bearer must reach protected marker; anonymous must not",
            marker_access=valid, anonymous_access=anonymous,
            status=valid_status, anonymous_status=anon_status, exchange_ids=list(ids))
        if valid is not True or anonymous is not False:
            return finish()
        unsigned = _encode({**header, "alg": "none"}) + "." + parts[1] + "."
        # Change significant signature bits, not merely ignored base64 padding bits.
        bad_signature = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        candidates = {"unsigned": unsigned,
                      "invalid_signature": ".".join([*parts[:2], bad_signature])}
        fixture = policy.get("fixture") or {}
        issuer = fixture.get("issuer_url") if isinstance(fixture, dict) else None
        local = (isinstance(fixture, dict) and fixture.get("disposable") is True
                 and ctx.scope.resource_lifecycle == "disposable_resettable"
                 and type(fixture.get("clock")) is int and _local(url) and _local(issuer)
                 and _origin(url) == _origin(issuer) and ctx.http.in_scope(issuer))
        if local:
            local = (type(claims.get("exp")) is int and type(claims.get("nbf")) is int
                     and claims["nbf"] <= fixture["clock"] < claims["exp"])
        variants = fixture.get("variants", {}) if isinstance(fixture, dict) else {}
        for case in SUPPORTED_CASES:
            begin = len(ids)
            try:
                if case not in candidates:
                    if not local:
                        row(case, "blocked", "declared disposable scoped loopback fixture required")
                        continue
                    if (not isinstance(variants, dict) or not variants.get(case)):
                        row(case, "unresolved", "fixture-issued named variant unavailable")
                        continue
                    candidate = _credential(ctx, variants[case])
                    if not _variant_ok(case, baseline, candidate, fixture["clock"], ctx.http, issuer):
                        row(case, "unresolved", "variant does not isolate the declared rule")
                        continue
                else:
                    candidate = candidates[case]
                accepted, status = await probe(candidate)
                still_valid, _ = await probe(baseline)
                negative, _ = await probe(None)
                if still_valid is not True or negative is not False or accepted is None:
                    state = "unresolved"
                elif case in POSITIVE_CONTROLS:
                    state = "control_valid" if accepted else "unresolved"
                else:
                    state = "violation" if accepted else "observed_rejection"
                row(case, state, "protected marker comparison, not general token validation",
                    marker_access=accepted, status=status,
                    baseline_access=still_valid, anonymous_access=negative,
                    exchange_ids=ids[begin:])
            except PermissionError:
                row(case, "blocked", "issuer/key reference outside approved local scope")
            except (ValueError, TypeError, binascii.Error, UnicodeError):
                row(case, "unresolved", "named variant missing or unsupported")
            except (ScopeViolation, TransportFailure):
                row(case, "blocked", "guarded request unavailable")
    except (ScopeViolation, TransportFailure):
        row("baseline", "blocked", "guarded request unavailable")
    return finish()


def _validate(policy):
    if (not isinstance(policy, dict) or set(policy) != {"schema", "method", "cases"}
            or policy.get("schema") != SCHEMA or policy.get("method") != METHOD
            or not isinstance(policy.get("cases"), list)
            or not 1 <= len(policy["cases"]) <= 40):
        raise ValueError("policy envelope")
    names = set()
    for case in policy["cases"]:
        if (not isinstance(case, dict) or not {"id", "url", "identity", "marker"} <= case.keys()
                or case.keys() - {"id", "url", "identity", "marker", "fixture"}):
            raise ValueError("case shape")
        for field in ("id", "identity"):
            if not isinstance(case[field], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", case[field]):
                raise ValueError("case label")
        if case["id"] in names:
            raise ValueError("duplicate case")
        names.add(case["id"])
        if not isinstance(case["url"], str) or len(case["url"]) > 2048:
            raise ValueError("url")
        parts = urlsplit(case["url"])
        _ = parts.port
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username
                or parts.password or parts.query or parts.fragment
                or any(c in case["url"] for c in "\r\n\t")):
            raise ValueError("url")
        if not isinstance(case["marker"], str) or not 1 <= len(case["marker"]) <= 200:
            raise ValueError("marker")
        fixture = case.get("fixture")
        if fixture is not None:
            if (not isinstance(fixture, dict) or set(fixture) != {
                    "disposable", "issuer_url", "clock", "variants"}
                    or not isinstance(fixture["issuer_url"], str)
                    or not isinstance(fixture["variants"], dict)
                    or fixture["variants"].keys() - set(FIXTURE_CASES)):
                raise ValueError("fixture shape")
            for label in fixture["variants"].values():
                if not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", label):
                    raise ValueError("variant label")


async def run(ctx: ToolContext) -> ToolResult:
    """Execute only a closed, accepted owner-policy envelope; params are ignored."""
    policy = getattr(ctx, "owner_policy", None)
    try:
        if getattr(ctx, "owner_policy_error", None):
            raise ValueError("owner policy unavailable")
        _validate(policy)
    except (ValueError, TypeError):
        return ToolResult(
            summary="Token policy unavailable: accepted closed owner-policy envelope required",
            counts={"cases": 0, "violations": 0},
            observations=[Observation(key="token.policy", label="Token policy unresolved",
                facts={"schema": SCHEMA, "method": METHOD,
                       "cases": [{"case": "prerequisites", "state": "unresolved",
                                  "reason": "accepted closed owner-policy envelope required",
                                  "whole_requirement_pass": False}],
                       "unresolved": ["Source/configuration review remains required."]})])
    result = ToolResult(summary="Bounded token experiments; no ASVS compliance determination")
    for case in policy["cases"]:
        one = await _run_case(ctx, case, case["id"])
        result.observations.extend(one.observations)
        for key, count in one.counts.items():
            result.counts[key] = result.counts.get(key, 0) + count
    return result
