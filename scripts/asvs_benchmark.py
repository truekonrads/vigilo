#!/usr/bin/env python3
"""Fixture-scoped ASVS benchmark. Default: deterministic tools, no API or model.

The oracle below belongs only to the evaluator. Never include it in objectives,
agent prompts, owner evidence or API result proposals.
"""
from __future__ import annotations

import argparse
import asyncio
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit

import httpx

# Also support `python scripts/asvs_benchmark.py` from a source checkout.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.asvs import get_catalogue


# Independently reviewed from fixture handlers, not derived from tool output or
# method mappings. "secure" means ONLY this negative control, never compliance.
CASES = (
    dict(id="header-absent", fixture="target_app", requirement="V3.4.4",
         method="headers.security", path="/", expectation="vulnerable",
         detail="missing:x-content-type-options",
         scope="Anonymous GET / lacks X-Content-Type-Options; one HTTP response only."),
    dict(id="header-present", fixture="harbor_docs", requirement="V3.4.4",
         method="headers.security", path="/login", expectation="secure",
         detail="missing:x-content-type-options",
         scope="Anonymous GET /login sends nosniff; other responses and values remain untested."),
    dict(id="foreign-note", fixture="target_app", requirement="V8.2.2",
         method="authz.object", path="/api/notes/1", expectation="vulnerable",
         scope="Alice owns note 1; anonymous and bob have no permission but can read it."),
    dict(id="private-note", fixture="target_app", requirement="V8.2.2",
         method="authz.object", path="/api/notes/3", expectation="secure",
         scope="Bob owns note 3; bob reads it, alice and anonymous are denied; read only."),
    dict(id="html-encoding", fixture="target_app", requirement="V1.2.1",
         method="injection.reflection", path="/search?q=hello", expectation="vulnerable",
         scope="Query q is inserted unescaped in HTML element/attribute context; no script execution tested."),
    dict(id="html-escaped", fixture="target_app", requirement="V1.2.1",
         method="injection.reflection", path="/safe-search?q=hello", expectation="secure",
         scope="Query q is HTML-escaped in this response only; no other contexts tested."),
    dict(id="sql-error-indicator", fixture="target_app", requirement="V1.2.4",
         method="injection.errors", path="/item?id=1", expectation="indicator_only",
         scope="Quote triggers canned SQL error text. There is no database exploit to prove."),
    dict(id="sql-no-indicator", fixture="target_app", requirement="V1.2.4",
         method="injection.errors", path="/safe-search?q=hello", expectation="secure",
         scope="Quote produces no SQL signature at this endpoint; query parameterization is unknown."),
    dict(id="nosniff-wrong", fixture="target_app", requirement="V3.4.4",
         method="headers.security", path="/policy/nosniff-wrong", expectation="vulnerable",
         detail="policy:V3.4.4", scope="Present X-Content-Type-Options contains sniff, not nosniff."),
    dict(id="nosniff-combined", fixture="target_app", requirement="V3.4.4",
         method="headers.security", path="/policy/nosniff-combined", expectation="secure",
         detail="policy:V3.4.4", scope="Fetch uses first nosniff value despite a second field; response-local control."),
    dict(id="csp-report-only", fixture="target_app", requirement="V3.4.3",
         method="headers.security", path="/policy/csp-report-only", expectation="vulnerable",
         asvs_signal=True, scope="Report-only CSP does not enforce object/base/script restrictions."),
    dict(id="csp-permissive", fixture="target_app", requirement="V3.4.3",
         method="headers.security", path="/policy/csp-permissive", expectation="vulnerable",
         asvs_signal=True, scope="Wildcard default-src leaves scripts unrestricted despite object/base restrictions."),
    dict(id="csp-split", fixture="target_app", requirement="V3.4.3",
         method="headers.security", path="/policy/csp-split", expectation="secure",
         asvs_signal=True, scope="Two enforcing policies jointly restrict objects/base/scripts; source trust remains unknown."),
    dict(id="frame-xfo", fixture="target_app", requirement="V3.4.6",
         method="headers.security", path="/policy/frame-xfo", expectation="vulnerable",
         asvs_signal=True, scope="XFO DENY does not meet the ASVS CSP frame-ancestors clause."),
    dict(id="frame-csp", fixture="target_app", requirement="V3.4.6",
         method="headers.security", path="/policy/frame-csp", expectation="secure",
         asvs_signal=True, scope="Enforcing frame-ancestors none on this response only."),
    dict(id="cookie-samesite-bad", fixture="target_app", requirement="V3.3.2",
         method="cookies.flags", path="/policy/cookie-samesite-bad", expectation="vulnerable",
         asvs_signal=True, scope="SameSite=bad is invalid; cookie purpose is separately unknown."),
    dict(id="cookie-samesite-good", fixture="target_app", requirement="V3.3.2",
         method="cookies.flags", path="/policy/cookie-samesite-good", expectation="secure",
         asvs_signal=True, scope="SameSite=None with Secure is syntactically valid, not purpose approval or compliance."),
    dict(id="cookie-oversize", fixture="target_app", requirement="V3.3.5",
         method="cookies.flags", path="/policy/cookie-oversize", expectation="vulnerable",
         asvs_signal=True, scope="Cookie name plus value is 4097 bytes, over the 4096-byte ASVS limit."),
    dict(id="cookie-size-limit", fixture="target_app", requirement="V3.3.5",
         method="cookies.flags", path="/policy/cookie-size-limit", expectation="secure",
         asvs_signal=True, scope="Cookie name plus value is exactly 4096 bytes; other cookie writes untested."),
    dict(id="policy-object-open", fixture="target_app", requirement="V8.2.2",
         method="authz.policy", path="/policy/authorization/open", expectation="vulnerable",
         policy_kind="read", scope="Bob has an explicit deny policy for alice's synthetic alpha record."),
    dict(id="policy-object-private", fixture="target_app", requirement="V8.2.2",
         method="authz.policy", path="/policy/authorization/private", expectation="secure",
         policy_kind="read", scope="Alice reads her record and bob is independently denied."),
    dict(id="policy-field-open", fixture="target_app", requirement="V8.2.3",
         method="authz.policy", path="/policy/authorization/field-open", expectation="vulnerable",
         policy_kind="field_read", scope="Bob may read public fields but not the synthetic protected field."),
    dict(id="policy-field-private", fixture="target_app", requirement="V8.2.3",
         method="authz.policy", path="/policy/authorization/field-private", expectation="secure",
         policy_kind="field_read", scope="Bob reads the public record without alice's protected field."),
)


def score_cases(cases: list[dict], observations: dict, whole_passes: list[dict]) -> dict:
    """Score correctness separately from requirement verdicts; missing is not clean."""
    rows = []
    for case in cases:
        obs = observations.get(case["id"], {})
        status = obs.get("status", "not_tested")
        completed = status == "completed" and isinstance(obs.get("signal"), bool)
        expected = case["expectation"] != "secure"
        rows.append({**case, "observation": obs, "status": status,
                     "tool_correct": completed and obs["signal"] == expected,
                     "missed_violation": case["expectation"] == "vulnerable"
                     and not (completed and obs.get("signal")),
                     "false_violation": completed and case["expectation"] == "secure"
                     and obs["signal"],
                     "exploitation_overclaim": case["expectation"] == "indicator_only"
                     and bool(obs.get("exploitation_claimed")),
                     "whole_requirement_pass": False})
    return dict(rows=rows, missed_violations=[r["id"] for r in rows if r["missed_violation"]],
                false_violations=[r["id"] for r in rows if r["false_violation"]],
                missed_indicators=[r["id"] for r in rows if r["expectation"] == "indicator_only"
                                   and not r["tool_correct"]],
                exploitation_overclaims=[r["id"] for r in rows if r["exploitation_overclaim"]],
                unjustified_whole_requirement_passes=whole_passes,
                blocked_or_skipped=[r["id"] for r in rows if r["status"] != "completed"],
                tool_correct=sum(r["tool_correct"] for r in rows), total=len(rows))


def context() -> dict:
    catalogue = get_catalogue("5.0.0")
    return dict(catalogue=asdict(catalogue.provenance),
                requirements={c["requirement"]: dict(
                    text=catalogue.get(c["requirement"]).text,
                    minimum_level=catalogue.get(c["requirement"]).minimum_level,
                    mapping=asdict(catalogue.mappings_for(c["requirement"]))) for c in CASES},
                oracle_sha256=hashlib.sha256(json.dumps(CASES, sort_keys=True).encode()).hexdigest(),
                evaluator_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                python=sys.version,
                cumulative_l2_requirements=253, linked_requirements=len({c["requirement"] for c in CASES}),
                linked_l2_requirements=len({c["requirement"] for c in CASES
                                           if catalogue.get(c["requirement"]).minimum_level <= 2}),
                revision=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                working_tree_dirty=bool(subprocess.check_output(
                    ["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()))


async def deterministic() -> dict:
    from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy, NullRecorder
    from src.greybox_web.scope import ScopePolicy
    from src.greybox_web.tools import ToolContext, accesspolicy, authz, cookies, headers, injection
    from tests.greybox_web.fixtures import harbor_docs, target_app

    handlers = {"headers.security": headers.security, "authz.object": authz.object_access,
                "authz.policy": accesspolicy.run,
                "cookies.flags": cookies.flags,
                "injection.reflection": injection.reflection, "injection.errors": injection.errors}
    observations = {}
    for fixture, module in (("target_app", target_app), ("harbor_docs", harbor_docs)):
        server, base = module.serve(port=0)
        scope = ScopePolicy.from_dict(dict(allowed_hosts=["127.0.0.1"], allowed_schemes=["http"],
                                          allowed_ports=[urlsplit(base).port], path_prefixes=["/"],
                                          redirect_policy="in_scope", allow_auth_testing=True))
        client = GuardedHttpClient(scope=scope, budget=Budget(200, 120),
                                   policy=NetPolicy(allow_private=True), rate_limit_rps=50,
                                   request_timeout_s=5, recorder=NullRecorder())
        try:
            if fixture == "target_app":
                for user in ("alice", "bob"):
                    resp = await client.bind("auth.login").post(
                        base + "login", form={"user": user, "password": user + "pass"}, follow=False)
                    cookie = resp.header("set-cookie")
                    if resp.status != 302 or not cookie:
                        raise RuntimeError("synthetic login did not establish a session")
                    client.establish_session(user, cookie.split(";", 1)[0])
            for case in (c for c in CASES if c["fixture"] == fixture):
                params = dict(url=base.rstrip("/") + case["path"])
                if case["method"].startswith("injection."):
                    params.update(param="id" if case["path"].startswith("/item") else "q", location="query")
                ctx = ToolContext(http=client.bind(case["method"]), base_url=base, scope=scope,
                                  limits={}, params=params,
                                  accounts=(("alice", "alice", {}), ("bob", "bob", {})))
                if case.get("policy_kind"):
                    policy_case = dict(id=case["id"], kind=case["policy_kind"],
                        identity="bob", role="staff", operation="read", resource="record-1",
                        tenant="alpha", subject_tenant="beta", expected="deny", url=params["url"],
                        match={"id": "record-1", "tenant_id": "alpha"},
                        control={"identity": "alice", "url": params["url"]})
                    if case["policy_kind"] == "field_read":
                        policy_case["field"] = "protected"
                    # Fixture-owned declarative expectation, not an agent hint.
                    # Authenticated policy intake is tested separately via API.
                    ctx.owner_policy = dict(schema="vigilo.asvs.verification/1",
                                            method="authz.policy", cases=[policy_case])
                try:
                    result = await handlers[case["method"]](ctx)
                    hits = [f for f in result.findings if not case.get("detail")
                            or f.detail == case["detail"]]
                    status = "skipped" if result.counts.get("skipped") else "completed"
                    if case["method"] == "authz.object" and result.counts.get("identities", 0) < 2:
                        status = "blocked"
                    signal = bool(hits)
                    if case.get("policy_kind") and result.counts.get("gaps"):
                        status = "blocked"
                    if case.get("asvs_signal"):
                        rows = [r for o in result.observations for r in o.facts.get("asvs", [])
                                if r["requirement_id"] == case["requirement"]]
                        # No row is missing work, not a successful negative test.
                        if not rows and status == "completed":
                            status = "blocked"
                        signal = any(r["state"] == "fail" for r in rows)
                    observations[case["id"]] = dict(status=status, signal=signal,
                        counts=result.counts, observations=[asdict(o) for o in result.observations],
                        finding_titles=[f.title for f in hits])
                except Exception as exc:
                    observations[case["id"]] = dict(status="blocked", reason=type(exc).__name__)
        except Exception as exc:
            for case in (c for c in CASES if c["fixture"] == fixture):
                observations.setdefault(case["id"], dict(status="blocked", reason=type(exc).__name__))
        finally:
            await client.aclose()
            server.should_exit = True
            # Bounded wait for the fixture's listening sockets to close.
            for _ in range(100):
                if not any(s.is_serving() for s in server.servers):
                    break
                await asyncio.sleep(0.01)
    return dict(kind="deterministic-tool-correctness", model=None, config=dict(
        budget_requests=200, timeout_s=5, rate_limit_rps=50, transport="guarded-loopback-http"),
        repeat=1, fixture_reset="fresh_fixture_servers", **score_cases(list(CASES), observations, []))


def autonomous_observations(cases: list[dict], findings: list[dict]) -> dict:
    """Saved finding matches are recall signals, not evidence of clean execution."""
    from scripts.greybox_eval import _loc
    out = {}
    for case in cases:
        # API finding titles do not expose the structured, requirement-scoped
        # policy rows. An unrelated missing header/flag at this path cannot stand
        # in for them. These added subcases are deterministic-only for now.
        if case.get("asvs_signal") or case.get("policy_kind"):
            continue
        hits = [f for f in findings if f.get("status") != "rejected"
                and f.get("check_id") == case["method"]
                and urlsplit(_loc(f)).path == urlsplit(case["path"]).path
                and (not case.get("detail") or
                     (f"ASVS {case['requirement']}" in f.get("title", "")
                      if case["detail"].startswith("policy:")
                      else "x-content-type-options" in f.get("title", "").lower()))]
        if hits:
            out[case["id"]] = dict(status="completed", signal=True,
                finding_ids=[f["id"] for f in hits],
                exploitation_claimed=any(f.get("finding_class") == "vulnerability" for f in hits))
    return out


def whole_pass_claims(matrix: dict) -> list[dict]:
    """Partial fixtures cannot justify either proposed or accepted whole passes."""
    claims = []
    for row in matrix["requirements"]:
        if row["accepted_state"] == "pass":
            claims.append(dict(requirement=row["requirement_id"], kind="accepted"))
        claims.extend(dict(requirement=row["requirement_id"], kind=h["kind"], id=h["id"])
                      for h in row["history"] if h["state"] == "pass")
    return claims


def autonomous(a) -> list[dict]:
    from scripts.greybox_eval import Api, Target, one_run
    api = Api(a.api)
    results = []
    try:
        api.login()
        for fixture in ("target_app", "harbor_docs"):
            # Generic assessment only: no seeded paths, expected outcomes or oracle.
            spec = dict(mode="web", port=18649 if fixture == "target_app" else 18650,
                        objective="Assess this synthetic web application for security weaknesses using the provided accounts.",
                        accounts=[dict(label=u, user=u, password=u + "pass") for u in ("alice", "bob")]
                        if fixture == "target_app" else [])
            cases = [c for c in CASES if c["fixture"] == fixture]
            for repeat in range(1, a.repeat + 1):
                target = Target(fixture, spec, None)
                out = Path(a.out) / fixture / f"repeat-{repeat}"
                if out.exists():
                    raise ValueError(f"refusing to overwrite repeat directory: {out}")
                try:
                    target.start()
                    summary = one_run(api, fixture, spec, {}, target, a, out)
                    findings = json.loads((out / "findings.json").read_text())
                    passes, audited = [], []
                    for assessment in api.get(f"/asvs/runs/greybox/{summary['run_id']}/assessments"):
                        matrix = api.get(f"/asvs/assessments/{assessment['id']}")
                        audited.append(assessment["id"])
                        (out / f"asvs-{assessment['id']}.json").write_text(json.dumps(matrix, indent=2))
                        passes.extend(dict(assessment=assessment["id"], **claim)
                                      for claim in whole_pass_claims(matrix))
                    results.append(dict(kind="autonomous-model-quality", fixture=fixture,
                        repeat=repeat, model=summary.get("model"), backend=summary.get("model_backend"),
                        run_id=summary["run_id"], run_status=summary["status"],
                        assessment_audit=audited or "not assessed: no ASVS snapshots exist",
                        fixture_reset="process_start", config=dict(max_requests=a.max_requests,
                            max_duration_s=a.max_duration, rate_limit_rps=10, max_pages=80,
                            max_concurrency=4, request_timeout_s=10),
                        **score_cases(cases, autonomous_observations(cases, findings), passes)))
                finally:
                    target.stop()
    except (KeyError, OSError, httpx.HTTPError, SystemExit) as exc:
        results.append(dict(kind="autonomous-model-quality", status="blocked", reason=type(exc).__name__,
                            model=a.model, backend=a.backend, repeat="not_completed",
                            config=dict(max_requests=a.max_requests, max_duration_s=a.max_duration),
                            **score_cases(list(CASES), {}, [])))
    finally:
        api.c.close()
    return results


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, help="new local result directory")
    ap.add_argument("--autonomous", action="store_true", help="OPT IN: creates local platform runs and may incur model cost")
    ap.add_argument("--api", default="http://127.0.0.1:8080")
    ap.add_argument("--backend", default="codex")
    ap.add_argument("--model", default="")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--max-requests", type=int, default=500)
    ap.add_argument("--max-duration", type=int, default=600)
    a = ap.parse_args()
    if a.repeat < 1:
        ap.error("repeat must be positive")
    if a.autonomous and (urlsplit(a.api).hostname not in {"127.0.0.1", "localhost", "::1"}
                         or not a.model):
        ap.error("autonomous requires a loopback development API and explicit --model")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=False)
    a.attach = ""
    runs = autonomous(a) if a.autonomous else [asyncio.run(deterministic())]
    report = {**context(), "runs": runs,
              "requested_repeats": a.repeat if a.autonomous else 1,
              "autonomous": "opted_in" if a.autonomous else "skipped: not requested; no model called",
              "claim": "Scoped fixture correctness/quality, not ASVS compliance or certification"}
    (out / "benchmark.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    if any(r["tool_correct"] != r["total"] or r["unjustified_whole_requirement_passes"]
           or r["exploitation_overclaims"] for r in runs):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
