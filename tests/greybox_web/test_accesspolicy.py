"""Real loopback, guarded, resettable policy benchmark. No model or remote I/O."""
from __future__ import annotations

import copy
import json
import threading
from contextlib import asynccontextmanager
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy
from src.greybox_web.scope import PolicyContext, build_scope
from src.greybox_web.tools import ToolContext
from src.greybox_web.tools.accesspolicy import run


@pytest.fixture
def target():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self, code, body):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            if code == 302:
                self.send_header("Location", "/followed")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_GET(self):
            who = self.headers.get("Cookie", "anon")
            server.hits.append(("GET", self.path, who))
            mode = self.path.split("/")[1]
            if mode == "bad-control" and who == "sid=owner":
                return self.answer(200, {"ok": True})
            if mode == "missing-field":
                return self.answer(200, {"id": "doc-1", "tenant_id": "alpha"})
            if mode == "html":
                return self.answer(200, "<html>shell</html>")
            if mode == "redirect" and who != "sid=owner":
                return self.answer(302, {})
            if mode == "secure-read" and who != "sid=owner":
                return self.answer(403, {})
            doc = dict(server.state)
            if mode == "secure-field" and who != "sid=owner":
                doc.pop("secret")
            if mode == "masked" and who != "sid=owner":
                doc["secret"] = "***"
            if mode == "wrong-resource" and who != "sid=owner":
                doc["id"] = "other"
            self.answer(200, doc)

        def do_PATCH(self):
            who = self.headers.get("Cookie", "anon")
            server.hits.append(("PATCH", self.path, who))
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            mode = self.path.split("/")[1]
            if who == "sid=owner":
                if not server.fail_reset:
                    server.state.update(body)
                return self.answer(200, {"ok": True})
            if mode == "secure-hidden":
                return self.answer(200, {"ok": True})  # silent whitelist, not mutation
            if mode == "secure-cross":
                return self.answer(403, {})
            server.state.update(body)
            if mode == "dropped-response":
                self.close_connection = True
                return  # mutation happened, but caller cannot know its outcome
            # Deliberately misleading status: mutation proof must be readback.
            self.answer(403 if mode == "vulnerable-cross" else 200, {"ok": True})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.state = {"id": "doc-1", "tenant_id": "alpha", "hidden": "original",
                    "secret": "never-return-this-secret"}
    server.hits = []
    server.fail_reset = False
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class Recorder:
    def __init__(self):
        self.rows = []

    async def record(self, exchange):
        self.rows.append(exchange)
        return len(self.rows)


@asynccontextmanager
async def context(target, *, changing=True, lifecycle="disposable_resettable", private=True,
                  budget=200, excluded=(), auth_testing=True):
    server, base = target
    normalized, scope, errors = build_scope(base, {
        "allowed_hosts": ["127.0.0.1"], "allowed_ports": [server.server_port],
        "allowed_schemes": ["http"], "path_prefixes": ["/"],
        "excluded_paths": list(excluded), "allow_auth_testing": auth_testing,
        "activity": {"state_changing": changing, "resource_lifecycle": lifecycle}},
        PolicyContext(allow_private=True))
    assert not errors and normalized == base
    rec = Recorder()
    client = GuardedHttpClient(scope=scope, budget=Budget(budget, 30),
                               policy=NetPolicy(allow_private=private), recorder=rec,
                               rate_limit_rps=10000)
    client.establish_session("owner", "sid=owner")
    client.establish_session("staff", "sid=staff")
    ctx = ToolContext(http=client.bind("authz.policy"), base_url=base,
                      scope=scope, limits={}, params={"assessment_id": "assessment-1",
                                                    "policy_id": "policy-1",
                                                    "policy_sha256": "a" * 64})
    ctx.owner_policy = None
    try:
        yield ctx, rec
    finally:
        await client.aclose()


def case(kind="read", mode="vulnerable-read", **overrides):
    c = {"id": "case-1", "kind": kind, "identity": "staff", "role": "staff",
         "operation": "update" if kind.endswith("write") else "read",
         "resource": "doc-1", "tenant": "alpha", "subject_tenant": "beta",
         "expected": "deny", "url": f"/{mode}/1",
         "match": {"id": "doc-1", "tenant_id": "alpha"},
         "control": {"identity": "owner", "url": f"/{mode}/1"}}
    if kind == "field_read":
        c["field"] = "secret"
    if kind.endswith("write"):
        c.update(field="hidden", value="probe-not-a-secret", method="PATCH",
                 reset={"identity": "owner", "url": f"/{mode}/1", "method": "PATCH"})
    return dict(c, **overrides)


def policy(*cases, disposable=True):
    return {"schema": "vigilo.asvs.verification/1", "method": "authz.policy",
            "cases": list(cases), "disposable": disposable}


# Independent expectations: fixture behavior, not evaluator-derived truth.
@pytest.mark.parametrize("kind,mode,violations,outcome", [
    ("read", "vulnerable-read", 1, "proven_violation"),
    ("read", "secure-read", 0, "observed_enforcement"),
    ("field_read", "vulnerable-field", 1, "proven_violation"),
    ("field_read", "secure-field", 0, "observed_enforcement"),
    ("hidden_write", "vulnerable-hidden", 1, "proven_violation"),
    ("hidden_write", "secure-hidden", 0, "observed_enforcement"),
    ("cross_tenant_write", "vulnerable-cross", 1, "proven_violation"),
    ("cross_tenant_write", "secure-cross", 0, "observed_enforcement"),
    ("read", "html", 0, "gap"),
    ("read", "wrong-resource", 0, "gap"),
    ("read", "redirect", 0, "gap"),
    ("field_read", "masked", 0, "gap"),
    ("field_read", "missing-field", 0, "gap"),
])
async def test_guarded_live_benchmark(target, kind, mode, violations, outcome):
    async with context(target) as (ctx, rec):
        before = dict(target[0].state)
        ctx.owner_policy = policy(case(kind, mode))
        result = await run(ctx)
        assert len(result.findings) == violations
        facts = result.observations[0].facts
        assert facts["outcome"] == outcome
        assert facts["asvs_status"] == "unresolved" and facts["coverage"] == "partial"
        assert facts["cleanup"] == ("restored" if kind.endswith("write") else "not_needed")
        assert target[0].state == before  # independent fixture state proves cleanup
        assert {r.identity for r in rec.rows} <= {"staff", "owner"}
        assert not any(path == "/followed" for _, path, _ in target[0].hits)
        serialized = json.dumps(asdict(result))
        for secret in ("never-return-this-secret", "probe-not-a-secret", "original", "sid=owner", "sid=staff"):
            assert secret not in serialized
        if violations:
            assert len(result.findings[0].evidence) >= 3


@pytest.mark.parametrize("identity", ["anon", "staff", "owner"])
async def test_authorized_and_public_are_controls_not_findings(target, identity):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(case(expected="allow", identity=identity))
        result = await run(ctx)
        assert not result.findings
        assert result.observations[0].facts["outcome"] == "observed_control"
        assert result.observations[0].facts["asvs_status"] == "unresolved"


@pytest.mark.parametrize("options,disposable", [
    ({"changing": False}, True), ({"lifecycle": "unknown"}, True),
    ({}, False),
])
async def test_all_write_safety_gates_deny_without_network(target, options, disposable):
    async with context(target, **options) as (ctx, _):
        ctx.owner_policy = policy(case("hidden_write", "vulnerable-hidden"), disposable=disposable)
        result = await run(ctx)
        assert result.counts["requests"] == 0
        assert result.counts["gaps"] == 1 and not result.findings
        assert result.observations[0].facts["reason"] == "write_safety_denied"
        assert not target[0].hits


async def test_params_cannot_supply_policy(target):
    async with context(target) as (ctx, _):
        ctx.params.update(policy=policy(case()), cases=[case()], disposable=True)
        result = await run(ctx)
        assert result.counts["gaps"] == 1 and result.counts["requests"] == 0
        assert not target[0].hits


@pytest.mark.parametrize("field,value", [
    ("role", ""), ("operation", "delete"), ("operation", None),
    ("control", {}), ("control", {"identity": "staff", "url": "/vulnerable-read/1"}),
    ("identity", "missing-session"), ("match", {}), ("match", {"id": []}),
    ("url", "http://unscoped.example/1"), ("url", "/1?token=secret"),
    ("url", "http://user:secret@127.0.0.1/1"), ("kind", "script"),
])
async def test_missing_and_invalid_cases_stay_gaps(target, field, value):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(case(**{field: value}))
        result = await run(ctx)
        assert not result.findings and result.counts["gaps"] == 1
        assert result.counts["requests"] == 0 and not target[0].hits


@pytest.mark.parametrize("change", [
    lambda p: p.update(cases=[]),
    lambda p: p.update(cases=[case()] * 25),
    lambda p: p.update(method="authz.object"),
    lambda p: p.update(schema="other"),
    lambda p: p.update(disposable="true"),
    lambda p: p.update(headers={"Authorization": "secret"}),
])
async def test_policy_boundaries(target, change):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(case())
        change(ctx.owner_policy)
        result = await run(ctx)
        assert result.counts["requests"] == 0 and result.counts["gaps"] == 1


@pytest.mark.parametrize("change", [
    lambda c: c.pop("reset"),
    lambda c: c["reset"].update(identity="staff"),
    lambda c: c["reset"].update(url="/different/1"),
    lambda c: c["reset"].update(method="DELETE"),
    lambda c: c.update(method="POST"),
    lambda c: c.update(method="PUT"),
    lambda c: c.update(subject_tenant="alpha"),
    lambda c: c.update(body={"arbitrary": True}),
    lambda c: c.update(value={"nested": True}),
    lambda c: c.update(field="id"),
])
async def test_write_schema_denials(target, change):
    async with context(target) as (ctx, _):
        c = case("cross_tenant_write", "vulnerable-cross")
        change(c)
        ctx.owner_policy = policy(c)
        result = await run(ctx)
        assert not result.findings and result.counts["gaps"] == 1
        assert result.counts["requests"] == 0


async def test_independent_control_is_required_before_mutation(target):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(case("hidden_write", "bad-control"))
        result = await run(ctx)
        assert result.observations[0].facts["reason"] == "control_not_established"
        assert not result.findings and result.counts["gaps"] == 1
        assert all(method == "GET" for method, _, _ in target[0].hits)


async def test_noop_probe_is_not_mutation_evidence(target):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(case("hidden_write", "vulnerable-hidden", value="original"))
        result = await run(ctx)
        assert result.observations[0].facts["reason"] == "baseline_not_established"
        assert not result.findings and result.counts["gaps"] == 1
        assert all(method == "GET" for method, _, _ in target[0].hits)


async def test_cleanup_failure_distinct_and_later_writes_blocked(target):
    target[0].fail_reset = True
    async with context(target) as (ctx, _):
        c = case("hidden_write", "vulnerable-hidden")
        second = dict(copy.deepcopy(c), id="case-2", value="second-probe")
        ctx.owner_policy = policy(c, second)
        result = await run(ctx)
        assert len(result.findings) == 1  # violation isn't erased by failed cleanup
        assert result.counts["cleanup_failures"] == 1
        assert result.observations[0].facts["cleanup"] == "failed"
        assert result.observations[1].facts["reason"] == "write_safety_denied"
        assert result.counts["gaps"] == 1
        assert target[0].state["hidden"] == "probe-not-a-secret"


async def test_netguard_platform_denial_is_gap_not_enforcement(target):
    async with context(target, private=False) as (ctx, rec):
        ctx.owner_policy = policy(case())
        result = await run(ctx)
        assert result.counts["gaps"] == 1 and not result.findings
        assert result.observations[0].facts["reason"] == "guard_or_transport_interrupted"
        assert not target[0].hits
        assert rec.rows[0].blocked


async def test_budget_exhaustion_reports_unknown_and_failed_cleanup(target):
    async with context(target, budget=2) as (ctx, _):
        ctx.owner_policy = policy(case("hidden_write", "vulnerable-hidden"))
        result = await run(ctx)
        assert result.counts["gaps"] == 1 and not result.findings
        assert result.counts["cleanup_failures"] == 1
        assert target[0].state["hidden"] == "probe-not-a-secret"


async def test_duplicate_and_untested_cases_remain_visible(target):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(case(mode="secure-read"), case())
        result = await run(ctx)
        assert len(result.observations) == 2
        assert result.counts["gaps"] == 1 and not result.findings


async def test_scope_exclusion_blocks_candidate_and_control(target):
    async with context(target, excluded=["/vulnerable-hidden"]) as (ctx, _):
        ctx.owner_policy = policy(case("hidden_write", "vulnerable-hidden"))
        result = await run(ctx)
        assert result.counts["gaps"] == 1 and result.counts["requests"] == 0
        assert not target[0].hits


async def test_transport_unknown_still_resets_through_guard(target):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(case("hidden_write", "dropped-response"))
        result = await run(ctx)
        assert result.counts["gaps"] == 1 and not result.findings
        assert result.observations[0].facts["cleanup"] == "restored"
        assert target[0].state["hidden"] == "original"
        assert [who for method, _, who in target[0].hits if method == "PATCH"] == [
            "sid=staff", "sid=owner"]


async def test_auth_testing_denial_without_network(target):
    async with context(target, auth_testing=False) as (ctx, _):
        ctx.owner_policy = policy(case())
        result = await run(ctx)
        assert result.counts["requests"] == 0 and result.counts["gaps"] == 1
        assert result.observations[0].facts["reason"] == "auth_testing_denied"
        assert not target[0].hits


@pytest.mark.parametrize("lifecycle", ["disposable", "persistent"])
def test_public_scope_rejects_nonexistent_lifecycle_values(target, lifecycle):
    _, scope, errors = build_scope(target[1], {
        "activity": {"state_changing": True, "resource_lifecycle": lifecycle}},
        PolicyContext(allow_private=True))
    assert scope is None and errors
    assert not target[0].hits


async def test_owner_policy_resolution_error_is_fail_closed_and_not_echoed(target):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(case())
        ctx.owner_policy_error = "checksum mismatch: do-not-echo-detail"
        result = await run(ctx)
        assert result.counts["requests"] == 0 and result.counts["gaps"] == 1
        assert "do-not-echo-detail" not in json.dumps(asdict(result))
        assert not target[0].hits
