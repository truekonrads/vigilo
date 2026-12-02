"""Real HTTP, real signatures, guarded issuance and independently isolated defects."""
from contextlib import asynccontextmanager
from dataclasses import asdict, replace
import json
from urllib.parse import urlsplit

import pytest

from src.greybox_web import redaction
from src.greybox_web.netguard import (
    Budget, BudgetExhausted, GuardedHttpClient, NetPolicy, ScopeViolation,
)
from src.greybox_web.scope import ScopePolicy
from src.greybox_web.tools import ToolContext
from src.greybox_web.tools import tokenpolicy as tool
from tests.greybox_web.fixtures import tokenpolicy as fixture


class Recorder:
    def __init__(self):
        self.rows = []
        self.tokens = []

    async def record(self, ex):
        # Assert registration at the recorder boundary, not retrospectively.
        for k, v in ex.request_headers:
            if k.lower() == "authorization" and v.startswith("Bearer "):
                token = v[7:]
                self.tokens.append(token)
                assert redaction.text(token) == redaction.MASK
        self.rows.append({"url": redaction.url(ex.url),
                          "request_headers": redaction.headers(ex.request_headers),
                          "response_headers": redaction.headers(ex.response_headers),
                          "body": redaction.body(
                              ex.response_body.decode() if ex.response_body else "")})
        return len(self.rows)


@pytest.fixture(scope="module")
def target():
    target, server, thread = fixture.serve()
    yield target
    server.should_exit = True
    thread.join(timeout=10)
    assert not thread.is_alive()


@asynccontextmanager
async def context(target, mode="secure", excluded=()):
    scope = ScopePolicy.from_dict({
        "allowed_hosts": ["127.0.0.1"], "allowed_schemes": ["http"],
        "allowed_ports": [urlsplit(target.base).port], "path_prefixes": ["/"],
        "excluded_paths": list(excluded), "allow_auth_testing": True,
        "redirect_policy": "in_scope", "activity": {
            "state_changing": True, "resource_lifecycle": "disposable_resettable"}})
    recorder = Recorder()
    client = GuardedHttpClient(scope=scope, budget=Budget(500, 500),
                               policy=NetPolicy(allow_private=True), recorder=recorder,
                               rate_limit_rps=10000, request_timeout_s=3)
    http = client.bind("token.policy")
    try:
        await http.request("POST", target.base + "reset", body=json.dumps({"mode": mode}),
                           content_type="application/json", follow=False, session="anon")
        # A trusted fixture provisioner issues through the same guard. Issuance
        # uses an Authorization response header: structure-masked before recording;
        # establish_session then registers the value before any subsequent use.
        for variant in fixture.VARIANTS:
            response = await http.request(
                "POST", target.base + "issuer", body=json.dumps({"variant": variant}),
                content_type="application/json", follow=False, session="anon")
            assert response.status == 200
            http.establish_session(variant, None, response.header("authorization"))
        ctx = ToolContext(http=http, scope=scope, base_url=target.base, params={}, limits={})
        ctx.owner_policy = {"schema": tool.SCHEMA, "method": tool.METHOD, "cases": [{
            "id": "fixture-test",
            "url": target.base + "protected", "marker": fixture.MARKER,
            "identity": "baseline", "fixture": {
                "disposable": True, "issuer_url": target.base + "issuer",
                "clock": fixture.CLOCK,
                "variants": {v: v for v in tool.FIXTURE_CASES}}}]}
        yield ctx, recorder, client
    finally:
        await client.aclose()


def rows(result):
    facts = result.observations[0].facts
    assert facts["schema"] == "vigilo.asvs.verification/1"
    assert facts["method"] == "token.policy"
    assert facts["unresolved"]
    assert "Source/configuration review" in facts["unresolved"][0]
    return {r["case"]: r for r in facts["cases"]}


def check_secrets(result, recorder):
    rendered = repr(asdict(result)) + repr(recorder.rows)
    assert "PRIVATE KEY" not in rendered
    assert recorder.tokens
    assert all(token not in rendered for token in recorder.tokens)
    assert "eyJ" not in rendered  # neither source nor mutated JWTs


async def test_secure_fixture_rejects_all_negative_variants_with_boundary_controls(target):
    async with context(target) as (ctx, rec, _):
        sessions = ctx.http.sessions()
        result = await tool.run(ctx)
        observed = rows(result)
        assert observed["baseline"]["state"] == "control_valid"
        for case in tool.SUPPORTED_CASES:
            assert observed[case]["state"] == (
                "control_valid" if case in tool.POSITIVE_CONTROLS else "observed_rejection")
        assert result.counts == {"cases": 17, "violations": 0}
        assert result.findings == []
        assert ctx.http.sessions() == sessions
        assert all(r["whole_requirement_pass"] is False for r in observed.values())
        assert all(len(observed[c]["exchange_ids"]) == 3 for c in tool.SUPPORTED_CASES)
        check_secrets(result, rec)


@pytest.mark.parametrize("mode", [c for c in tool.SUPPORTED_CASES
                                 if c not in tool.POSITIVE_CONTROLS])
async def test_individual_validation_defects_have_valid_baselines_and_exact_proof(target, mode):
    async with context(target, mode) as (ctx, rec, _):
        result = await tool.run(ctx)
        observed = rows(result)
        violations = {c for c, r in observed.items() if r["state"] == "violation"}
        expected = {mode, "expiry_boundary"} if mode == "expired" else {mode}
        assert violations == expected
        assert observed["baseline"]["state"] == "control_valid"
        assert all(observed[c]["marker_access"] and observed[c]["baseline_access"]
                   and not observed[c]["anonymous_access"] for c in violations)
        check_secrets(result, rec)


@pytest.mark.parametrize("mode", ["public", "broken_baseline"])
async def test_unusable_controls_are_not_violations(target, mode):
    async with context(target, mode) as (ctx, rec, _):
        result = await tool.run(ctx)
        assert list(rows(result)) == ["baseline"]
        assert rows(result)["baseline"]["state"] == "unresolved"
        assert len(target.requests) == 2
        assert result.counts["violations"] == 0
        check_secrets(result, rec)


async def test_work_order_policy_and_raw_tokens_cannot_supply_trust(target):
    async with context(target) as (ctx, rec, _):
        ctx.params = {"owner_policy": ctx.owner_policy, "token": "raw-untrusted-token"}
        ctx.owner_policy = None
        before = len(rec.rows)
        result = await tool.run(ctx)
        assert rows(result)["prerequisites"]["state"] == "unresolved"
        assert len(rec.rows) == before
        assert "raw-untrusted-token" not in repr(asdict(result))


async def test_auth_testing_disabled_makes_no_requests(target):
    async with context(target) as (ctx, rec, _):
        ctx.scope = replace(ctx.scope, allow_auth_testing=False)
        before = len(rec.rows)
        assert rows(await tool.run(ctx))["prerequisites"]["state"] == "unresolved"
        assert len(rec.rows) == before


@pytest.mark.parametrize("field,value", [
    ("disposable", False), ("issuer_url", "http://outside.invalid/issuer"),
    ("issuer_url", "http://127.0.0.1:1/issuer"), ("clock", None)])
async def test_fixture_oracle_not_declared_local_scoped_is_blocked(target, field, value):
    async with context(target) as (ctx, rec, _):
        ctx.owner_policy["cases"][0]["fixture"][field] = value
        result = await tool.run(ctx)
        observed = rows(result)
        assert all(observed[c]["state"] == "blocked" for c in tool.FIXTURE_CASES)
        assert len(target.requests) == 8  # baseline + two mutations, each with controls
        check_secrets(result, rec)


async def test_scope_denied_key_references_are_never_sent_to_target(target):
    async with context(target, excluded=["/keys"]) as (ctx, rec, _):
        result = await tool.run(ctx)
        observed = rows(result)
        assert observed["untrusted_jku"]["state"] == "blocked"
        assert observed["untrusted_x5u"]["state"] == "blocked"
        assert all(not r["url"].endswith("/keys") for r in rec.rows)
        assert len(target.requests) == 2 + 14 * 3


async def test_scope_denied_issuer_refuses_fixture_provisioning(target):
    # No fixture token can be issued when scope denies the oracle itself.
    with pytest.raises(ScopeViolation):
        async with context(target, excluded=["/issuer"]):
            pytest.fail("excluded issuance must not succeed")


async def test_redirect_response_is_not_followed_or_treated_as_access(target):
    async with context(target) as (ctx, rec, _):
        ctx.owner_policy["cases"][0]["url"] = target.base + "redirect"
        result = await tool.run(ctx)
        assert rows(result)["baseline"]["state"] == "unresolved"
        assert all("outside.invalid" not in r["url"] for r in rec.rows)


async def test_mismatched_variant_cannot_pretend_to_exercise_claim_rule(target):
    async with context(target) as (ctx, _, _):
        variants = ctx.owner_policy["cases"][0]["fixture"]["variants"]
        variants["expired"] = "wrong_audience"
        assert rows(await tool.run(ctx))["expired"]["state"] == "unresolved"


async def test_reset_restores_secure_behavior(target):
    async with context(target, "wrong_audience") as (ctx, _, _):
        assert rows(await tool.run(ctx))["wrong_audience"]["state"] == "violation"
    async with context(target, "secure") as (ctx, _, _):
        assert rows(await tool.run(ctx))["wrong_audience"]["state"] == "observed_rejection"


@pytest.mark.parametrize("extra", ["token", "authorization", "private_key", "jwks_url"])
async def test_policy_cannot_supply_raw_secrets_or_key_discovery(target, extra):
    async with context(target) as (ctx, rec, _):
        ctx.owner_policy["cases"][0][extra] = "untrusted-raw-input"
        before = len(rec.rows)
        result = await tool.run(ctx)
        assert rows(result)["prerequisites"]["state"] == "unresolved"
        assert len(rec.rows) == before
        assert "untrusted-raw-input" not in repr(asdict(result))


async def test_parent_policy_resolution_error_is_not_echoed_or_ignored(target):
    async with context(target) as (ctx, rec, _):
        ctx.owner_policy_error = "untrusted-error-with-secret"
        before = len(rec.rows)
        result = await tool.run(ctx)
        assert rows(result)["prerequisites"]["state"] == "unresolved"
        assert len(rec.rows) == before
        assert "untrusted-error-with-secret" not in repr(asdict(result))


async def test_non_disposable_scope_blocks_all_fixture_variants(target):
    async with context(target) as (ctx, _, _):
        ctx.scope = replace(ctx.scope, resource_lifecycle="unknown")
        observed = rows(await tool.run(ctx))
        assert all(observed[c]["state"] == "blocked" for c in tool.FIXTURE_CASES)


async def test_no_fixture_capability_does_not_become_general_validation(target):
    async with context(target) as (ctx, _, _):
        del ctx.owner_policy["cases"][0]["fixture"]
        observed = rows(await tool.run(ctx))
        assert observed["invalid_signature"]["state"] == "observed_rejection"
        assert all(observed[c]["state"] == "blocked" for c in tool.FIXTURE_CASES)


async def test_scope_denied_protected_url_makes_no_request(target):
    async with context(target) as (ctx, rec, _):
        ctx.owner_policy["cases"][0]["url"] = "http://outside.invalid/protected"
        before = len(rec.rows)
        assert rows(await tool.run(ctx))["prerequisites"]["state"] == "blocked"
        assert len(rec.rows) == before


async def test_external_key_reference_never_reaches_target_even_in_named_session(target):
    async with context(target) as (ctx, rec, _):
        candidate = tool._credential(ctx, "untrusted_jku")
        parts, header, _ = tool._jwt(candidate)
        header["jku"] = "http://outside.invalid/keys"
        modified = fixture.obj(header) + "." + ".".join(parts[1:])
        ctx.http.establish_session("untrusted_jku", None, "Bearer " + modified)
        result = await tool.run(ctx)
        assert rows(result)["untrusted_jku"]["state"] == "blocked"
        assert modified not in rec.tokens
        assert all("outside.invalid" not in r["url"] for r in rec.rows)


async def test_closed_envelope_allows_40_unique_cases_but_rejects_duplicate_ids(target):
    async with context(target) as (ctx, rec, _):
        case = ctx.owner_policy["cases"][0]
        ctx.owner_policy["cases"] = [{**case, "id": f"case-{i}"} for i in range(40)]
        tool._validate(ctx.owner_policy)
        ctx.owner_policy["cases"][-1]["id"] = "case-0"
        before = len(rec.rows)
        assert rows(await tool.run(ctx))["prerequisites"]["state"] == "unresolved"
        assert len(rec.rows) == before


@pytest.mark.parametrize("mode", ["server_errors", "drift"])
async def test_server_errors_and_disappearing_baselines_are_unresolved(target, mode):
    async with context(target, mode) as (ctx, rec, _):
        result = await tool.run(ctx)
        observed = rows(result)
        assert observed["baseline"]["state"] == "control_valid"
        assert observed["invalid_signature"]["state"] == "unresolved"
        assert result.counts["violations"] == 0
        check_secrets(result, rec)


async def test_anonymous_error_cannot_establish_protected_baseline(target):
    async with context(target, "anonymous_error") as (ctx, _, _):
        result = await tool.run(ctx)
        assert list(rows(result)) == ["baseline"]
        assert rows(result)["baseline"]["state"] == "unresolved"


async def test_request_budget_failure_cleans_up_temporary_identity(target):
    async with context(target) as (ctx, _, client):
        sessions = ctx.http.sessions()
        client.budget.max_requests = client.budget.used + 1
        with pytest.raises(BudgetExhausted):
            await tool.run(ctx)
        assert ctx.http.sessions() == sessions


async def test_external_issuer_claim_is_blocked_before_inducing_discovery(target):
    async with context(target) as (ctx, rec, _):
        candidate = tool._credential(ctx, "wrong_issuer")
        parts, _, claims = tool._jwt(candidate)
        claims["iss"] = "http://outside.invalid/issuer"
        modified = parts[0] + "." + fixture.obj(claims) + "." + parts[2]
        ctx.http.establish_session("wrong_issuer", None, "Bearer " + modified)
        result = await tool.run(ctx)
        assert rows(result)["wrong_issuer"]["state"] == "blocked"
        assert modified not in rec.tokens


async def test_baseline_external_key_reference_is_blocked_without_requests(target):
    async with context(target) as (ctx, rec, _):
        candidate = tool._credential(ctx, "baseline")
        parts, header, _ = tool._jwt(candidate)
        header["jku"] = "http://outside.invalid/keys"
        modified = fixture.obj(header) + "." + ".".join(parts[1:])
        ctx.http.establish_session("baseline", None, "Bearer " + modified)
        before = len(rec.rows)
        assert rows(await tool.run(ctx))["prerequisites"]["state"] == "blocked"
        assert len(rec.rows) == before
