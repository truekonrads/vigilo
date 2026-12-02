"""Bounded, resettable federation harness experiments; never an ASVS pass.

Owner envelope: schema, method, disposable=True, local_harness=True, cases.
Each case: id, component, control, idp_url, rp_url, identity_marker, clock, session
(an existing named harness identity, never the provided SSO cookie).
Resource-server strength cases additionally require auth_strength={acr_values:
[...], required_amr:[...], max_age_seconds:int, step_up:{acr_values:[...],
required_amr:[...]}}. Freshness is inclusive at max_age_seconds, rejects future
auth_time, and uses the declared local clock (no wall-clock waiting or skew).
ACR values are an explicit allowlist, not an inferred ordering; AMR requirements
are set inclusion. Step-up targets a distinct higher-assurance fixture operation.
URLs are explicit scoped loopback harness roots, on the SAME origin. The fixed
adapter uses IdP /prepare and /reset, RP /exercise, /readback and /reset. No
arbitrary paths, payloads, credentials, redirects, scripts or key URLs exist in
this vocabulary. Named lanes select fixture-local synthetic protocol material;
the material never crosses this tool's HTTP/evidence boundary.
Once any mutation is attempted, final reset and marker readbacks run in finally.
Cancellation becomes an unresolved interrupted result and halts subsequent cases.
Unverified cleanup likewise stops activity and demotes any experiment outcome to
nondecisive context. Cleanup never bypasses guard cancellation, scope or budgets;
if those deny reset, recovery remains an explicit owner responsibility.

This adapter establishes only the declared fixture's behavior, not production
OIDC/SAML interoperability, issuer trust configuration or source correctness.
It is not a replacement for a real client/SP integration adapter. A supplied
SSO cookie alone is deliberately insufficient.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
from urllib.parse import urlsplit

from src.greybox_web.netguard import BudgetExhausted, RunCancelled
from src.greybox_web.tools import Observation, ToolContext, ToolResult

SCHEMA = "vigilo.asvs.verification/1"
METHOD = "federation.policy"
CONTROLS = {
    "rp_client": ("valid_transaction", "state", "nonce", "issuer", "audience",
                  "transaction_binding", "multi_idp_mixup", "logout"),
    "resource_server": ("valid_transaction", "issuer", "audience", "revoked_access",
                        "acr", "amr", "auth_time_missing", "auth_time_stale",
                        "auth_time_future", "auth_time_boundary", "step_up", "step_up_valid"),
    "authorization_server": ("valid_transaction", "pkce_missing", "pkce_mismatch",
                             "redirect_binding", "code_reuse", "code_expiry",
                             "code_before_expiry", "refresh_rotation",
                             "refresh_revocation", "consent"),
    "saml": ("valid_transaction", "unsigned", "signature", "digest", "replay",
             "audience", "recipient", "multi_idp_identity_binding", "duplicate_id", "wrapping"),
}
STRENGTH = {"acr", "amr", "auth_time_missing", "auth_time_stale", "auth_time_future",
            "auth_time_boundary", "step_up", "step_up_valid"}
POSITIVE = {"valid_transaction", "code_before_expiry", "auth_time_boundary", "step_up_valid"}
LANES = ("baseline", "candidate", "control", "anonymous")
GAPS = [
    "Fixture-local behavior only; production protocol interoperability, source/configuration "
    "review, issuer/key provenance and trust stores remain unresolved.",
    "Authentication-strength upstream assurance remains unresolved: signed ACR/AMR/auth_time "
    "claims and local enforcement cannot prove the upstream authentication ceremony.",
    "SAML XMLDSig assurance is bounded to the declared fixture's enveloped RSA-SHA256, "
    "SHA256 digest and stdlib C14N 2.0 profile with pinned keys. Other algorithms, general "
    "XMLDSig/parser interoperability, comprehensive wrapping audit, metadata and certificate "
    "trust remain unresolved.",
]


def _root(value):
    if (not isinstance(value, str) or len(value) > 300
            or any(ord(c) <= 32 or ord(c) == 127 for c in value)):
        return False
    try:
        p = urlsplit(value)
        return (p.scheme in ("http", "https") and not p.username and not p.password
                and (p.port is None or 1 <= p.port <= 65535)
                and not p.query and not p.fragment and not value.endswith("/")
                and bool(re.fullmatch(r"/[a-zA-Z0-9/_-]+", p.path))
                and ".." not in p.path
                and ipaddress.ip_address(p.hostname).is_loopback)
    except ValueError:
        return False


def _origin(value):
    p = urlsplit(value)
    return p.scheme, p.hostname, p.port


def _strength_valid(value):
    def level(level_policy):
        if not isinstance(level_policy, dict) or set(level_policy) != {"acr_values", "required_amr"}:
            return False
        acr, amr = level_policy["acr_values"], level_policy["required_amr"]
        return (isinstance(acr, list) and 1 <= len(acr) <= 4
                and all(isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9:._/-]{1,100}", v) for v in acr)
                and len(set(acr)) == len(acr)
                and isinstance(amr, list) and 1 <= len(amr) <= 4
                and all(isinstance(v, str) and v in ("pwd", "otp", "hwk", "swk", "fpt", "mfa") for v in amr)
                and len(set(amr)) == len(amr))

    return (isinstance(value, dict)
            and set(value) == {"acr_values", "required_amr", "max_age_seconds", "step_up"}
            and level({k: value[k] for k in ("acr_values", "required_amr")})
            and type(value["max_age_seconds"]) is int and 1 <= value["max_age_seconds"] <= 3600
            and level(value["step_up"])
            and not set(value["step_up"]["acr_values"]) & set(value["acr_values"]))


def _case_valid(case):
    keys = {"id", "component", "control", "idp_url", "rp_url", "identity_marker", "clock", "session"}
    return (isinstance(case, dict) and (set(case) == keys or set(case) == keys | {"auth_strength"})
            and ("auth_strength" not in case or (case["component"] == "resource_server"
                                                and _strength_valid(case["auth_strength"])))
            and isinstance(case["id"], str)
            and re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", case["id"]) is not None
            and isinstance(case["component"], str) and case["component"] in CONTROLS
            and isinstance(case["control"], str)
            and case["control"] in CONTROLS[case["component"]]
            and case["identity_marker"] == "fixture-user"
            and isinstance(case["session"], str)
            and re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", case["session"]) is not None
            and case["session"] not in ("anon", "provided-cookie")
            and type(case["clock"]) is int and 0 <= case["clock"] <= 2_000_000_000)


async def run(ctx: ToolContext) -> ToolResult:
    rows, ids, examined = [], [], []

    def row(case_id, component, control, state, reason, **facts):
        rows.append(dict(case_id=case_id, component=component, control=control,
                         state=state, reason=reason, **facts))

    def finish():
        return ToolResult(
            summary="Federation: bounded local harness observations; no whole-ASVS passes",
            counts={"cases": len(rows), "violations": sum(r["state"] == "violation" for r in rows)},
            observations=[Observation(
                key=METHOD, label="Federation fixture experiments", exchange_ids=ids,
                facts={"schema": SCHEMA, "method": METHOD, "cases": rows,
                       "whole_requirement_pass": False, "unresolved": GAPS})],
            examined=sorted(set(examined)))

    policy = ctx.owner_policy
    if (ctx.owner_policy_error or not isinstance(policy, dict) or policy.get("schema") != SCHEMA
            or policy.get("method") != METHOD or set(policy) != {
                "schema", "method", "disposable", "local_harness", "cases"}
            or not isinstance(policy.get("cases"), list)
            or not 1 <= len(policy["cases"]) <= 40
            or not all(_case_valid(c) for c in policy["cases"])
            or len({c["id"] for c in policy["cases"]}) != len(policy["cases"])):
        row("prerequisites", None, None, "unresolved", "strict accepted owner policy required")
        return finish()
    if (policy["disposable"] is not True or policy["local_harness"] is not True
            or not ctx.scope.allow_auth_testing or not ctx.scope.state_changing
            or ctx.scope.resource_lifecycle != "disposable_resettable"):
        row("prerequisites", None, None, "unresolved",
            "auth, state-changing activity and declared disposable resettable harness required")
        return finish()

    halt_reason = None
    for case in policy["cases"]:
        cid, component, control = case["id"], case["component"], case["control"]
        if halt_reason:
            row(cid, component, control, "blocked", halt_reason, reset_verified=False)
            continue
        idp, rp = case["idp_url"], case["rp_url"]
        if (not _root(idp) or not _root(rp) or _origin(idp) != _origin(rp)
                or idp == rp or not all(ctx.http.in_scope(u) for u in (
                    idp, rp, idp + "/prepare", idp + "/reset", rp + "/exercise",
                    rp + "/readback", rp + "/reset"))):
            row(cid, component, control, "blocked", "both local IdP and RP must already be scoped")
            continue
        session = case["session"]
        if session not in {s["label"] for s in ctx.http.sessions()}:
            row(cid, component, control, "unresolved", "existing named harness session required")
            continue
        if component == "resource_server" and control in STRENGTH and "auth_strength" not in case:
            row(cid, component, control, "unresolved", "accepted auth-strength expectations required")
            continue

        mutation_attempted = False

        async def request(root, path, payload=None):
            nonlocal mutation_attempted
            url = root + path
            # Mark BEFORE awaiting: cancellation/transport loss can hide an applied
            # mutation, including the initial reset. Never assume it did not run.
            if payload is not None:
                mutation_attempted = True
            response = await ctx.http.request(
                "GET" if payload is None else "POST", url,
                body=None if payload is None else json.dumps(payload),
                content_type=None if payload is None else "application/json",
                follow=False, session=session, state_changing=payload is not None)
            ids.extend(response.exchange_ids)
            examined.append(url)
            if not 200 <= response.status < 300 or len(response.text) > 4096:
                raise ValueError("harness unavailable")
            doc = json.loads(response.text)
            if not isinstance(doc, dict):
                raise ValueError("invalid harness response")
            return doc

        async def read(lane):
            doc = await request(rp, "/readback?lane=" + lane)
            # Strict secret-free readback: no reflected assertions or token claims.
            if (set(doc) != {"identity", "effect", "rejected", "control"}
                    or doc["identity"] not in (None, "fixture-user", "other-user")
                    or type(doc["effect"]) is not bool or type(doc["rejected"]) is not bool
                    or doc["control"] not in (None, control)):
                raise ValueError("invalid marker readback")
            return doc

        async def reset():
            for root in (idp, rp):
                if await request(root, "/reset", {"reset": True}) != {"reset": True}:
                    raise ValueError("reset not acknowledged")
            for lane in LANES:
                if await read(lane) != {"identity": None, "effect": False,
                                        "rejected": False, "control": None}:
                    raise ValueError("reset not effective")

        async def exercise(lane, variant):
            doc = await request(idp, "/prepare", {
                "component": component, "control": control, "variant": variant,
                "lane": lane, "clock": case["clock"],
                **({"auth_strength": case["auth_strength"]} if "auth_strength" in case else {})})
            if doc != {"prepared": True, "signing": True}:
                raise ValueError("fixture control or signing unavailable")
            # Neither a 4xx nor a claimed rejection alone is validation evidence.
            # The POST must execute; independently read identity/effect afterwards.
            if await request(rp, "/exercise", {"lane": lane}) != {"executed": True}:
                raise ValueError("protocol operation not executed")
            return await read(lane)

        def valid(doc):
            return doc == {"identity": "fixture-user", "effect": True,
                           "rejected": False, "control": None}

        experiment = None
        interrupted = False
        reset_verified = False
        reason = "harness/signing/controls unavailable or protocol/readback failed"
        try:
            await reset()
            baseline = await exercise("baseline", "valid")
            anon = await read("anonymous")
            if not valid(baseline) or anon["effect"] or anon["identity"] is not None:
                raise ValueError("positive/anonymous baseline unavailable")
            candidate = await exercise("candidate", "candidate")
            unaffected = await exercise("control", "valid")
            if not valid(unaffected) or not valid(await read("baseline")):
                raise ValueError("unaffected identity control failed")
            if control in POSITIVE:
                state = "control_valid" if valid(candidate) else "unresolved"
            elif candidate["effect"] and candidate["identity"] is not None:
                state = "violation"
            elif candidate == {"identity": None, "effect": False,
                               "rejected": True, "control": control}:
                state = "observed_rejection"
            else:
                state = "unresolved"
            experiment = dict(state=state, identity_observed=candidate["identity"] is not None,
                              effect_observed=candidate["effect"])
        except (asyncio.CancelledError, RunCancelled, BudgetExhausted):
            interrupted = True
            reason = "experiment interrupted; protocol outcome may be unknown"
        except Exception:
            # Unknown outcomes are also nondecisive. Never persist exceptions or
            # response bodies, and never continue without verified isolation.
            pass
        finally:
            if mutation_attempted:
                try:
                    await reset()
                    reset_verified = True
                except asyncio.CancelledError:
                    interrupted = True
                    # A cancellation during cleanup may hide an applied reset.
                    # This explicitly resettable operation is idempotent; make one
                    # bounded fresh attempt and independently verify its effect.
                    # No detached/shielded task or source/socket bypass survives.
                    try:
                        await reset()
                        reset_verified = True
                    except (asyncio.CancelledError, Exception):
                        reset_verified = False
                except (RunCancelled, BudgetExhausted):
                    interrupted = True
                except Exception:
                    reset_verified = False

        if not reset_verified:
            halt_reason = "prior case cleanup unverified; no subsequent protocol activity permitted"
            reason = "final guarded reset/readback failed; disposable isolation is unresolved"
        elif interrupted:
            halt_reason = "prior case interrupted; no subsequent protocol activity permitted"
            reason = "experiment interrupted; final guarded reset independently verified"

        if experiment is not None and reset_verified and not interrupted:
            row(cid, component, control, experiment["state"],
                "fixture-local identity/effect readback with baseline, independent control and reset",
                identity_observed=experiment["identity_observed"],
                effect_observed=experiment["effect_observed"], reset_verified=True)
        else:
            row(cid, component, control, "unresolved", reason,
                reset_verified=reset_verified, interrupted=interrupted,
                **({"pre_reset_outcome": {**experiment, "decisive": False}} if experiment else {}))
    return finish()
