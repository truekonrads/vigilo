"""Real guarded disposable lifecycle cases, independently specified expectations."""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from dataclasses import asdict
from urllib.parse import urlsplit

import pytest

from src.greybox_web import redaction
from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy, ScopeViolation
from src.greybox_web.scope import ScopePolicy
from src.greybox_web.tools import ToolContext, authpolicy
from src.webapi.credential_guard import parse_login_secret
from tests.greybox_web.fixtures import authpolicy as fixture

# Explicit test matrix, not imported from the tool's vocabulary or validator.
KINDS = ["password", "password_change", "registration", "activation", "recovery",
         "mfa_enrollment", "otp_replay", "otp_expiry", "alternate_recovery"]
SECRETS = {"user": fixture.USER, "password": fixture.PASSWORD,
           "verification_secrets": {"weak": fixture.WEAK, "factor": fixture.FACTOR,
                                    "invalid": fixture.INVALID, "otp": fixture.OTP,
                                    "new_password": fixture.NEW_PASSWORD}}


def operation(url, fields=None, method="POST"):
    return {"url": url, "method": method, "session": "alice", "fields": {
        k: {"credential": v} for k, v in (fields or {}).items()}}


def policy(kind="password", mode="secure", method="POST"):
    root = f"/{mode}/{kind}"
    fields = {"password": "password", "factor": "factor"}
    bad = {"password": "weak", "factor": "invalid"}
    if kind in {"password", "password_change"}:
        fields["password"] = "new_password"
    if kind == "password_change":
        fields["current_password"] = "password"
        bad = {"password": "new_password", "current_password": "invalid"}
    if kind in {"otp_replay", "otp_expiry"}:
        fields["factor"] = "otp"
        bad = dict(fields)  # same issued factor, not a generated OTP guess
    if kind == "alternate_recovery":
        bad = {"password": "password"}  # genuinely weaker alternate path
    case = {"id": kind, "kind": kind, "account": "alice", "principal_field": "subject",
            "proof_url": root + "/proof",
            "baseline_state": {"changed": False, "uses": 0, "factor_verified": False,
                               "message_delivered": False},
            "control_state": {"changed": True, "uses": 1, "factor_verified": True,
                              "message_delivered": True},
            "reset": operation(root + "/reset"),
            "control": operation(root + "/apply", fields, method),
            "attempt": operation(root + "/apply", bad, method)}
    if kind not in {"password", "password_change"}:
        case["factor_ref"] = "otp" if kind in {"otp_replay", "otp_expiry"} else "factor"
    if kind == "otp_expiry":
        case["clock"] = {"mode": "disposable_local", "advance": operation(root + "/clock")}
    return {"schema": "vigilo.asvs.verification/1", "method": "auth.policy",
            "disposable": True, "controlled_delivery": True, "sink": "/sink", "cases": [case]}


class Recorder:
    def __init__(self):
        self.rows = []

    async def record(self, exchange):
        # Inspect redaction at record time, not after the tool has returned.
        self.rows.append({"url": redaction.url(exchange.url),
            "request": redaction.text(exchange.request_body or ""),
            "response": redaction.text((exchange.response_body or b"").decode()),
            "identity": exchange.identity})
        return len(self.rows)


@pytest.fixture
def lab():
    server, url, lab = fixture.serve()
    yield url, lab
    server.should_exit = True


@asynccontextmanager
async def context(lab, owner=None, activity=True, lifecycle="disposable_resettable", auth=True):
    url, target = lab
    scope = ScopePolicy.from_dict({"allowed_hosts": ["127.0.0.1"],
        "allowed_schemes": ["http"], "allowed_ports": [urlsplit(url).port],
        "path_prefixes": ["/"], "allow_auth_testing": auth,
        "activity": {"state_changing": activity, "resource_lifecycle": lifecycle}})
    rec = Recorder()
    client = GuardedHttpClient(scope=scope, budget=Budget(200, 60),
        policy=NetPolicy(allow_private=True), rate_limit_rps=1000, recorder=rec)
    http = client.bind("auth.policy")
    http.establish_session("alice", f"lab={fixture.SESSION}")
    ctx = ToolContext(http=http, base_url=url, scope=scope, limits={}, params={},
                      account_credentials=lambda _: parse_login_secret(json.dumps(SECRETS)))
    ctx.owner_policy = owner if owner is not None else policy()
    try:
        yield ctx, rec, target
    finally:
        await client.aclose()


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("mode,expected", [("secure", "secure_control"), ("vulnerable", "violation")])
async def test_guarded_lifecycle_matrix(lab, kind, mode, expected):
    async with context(lab, policy(kind, mode)) as (ctx, rec, target):
        result = await authpolicy.run(ctx)
        assert result.counts[expected] == 1, result.observations
        assert result.counts["cases"] == 1
        assert result.observations[0].exchange_ids
        # Verify actual final target state, independent of the result's judgment.
        assert target.states[(mode, kind)]["uses"] == 0
        assert target.states[(mode, kind)]["changed"] is False
        assert len([h for h in target.hits if h[1].endswith("/apply")]) == 2
        assert any(r["identity"] == "anon" for r in rec.rows)
        assert result.findings == []  # partial evidence, no automatic ASVS verdict
        assert all(o.facts.get("whole_requirement_pass") is not True for o in result.observations)
        serialized = json.dumps(asdict(result)) + json.dumps(rec.rows)
        for value in [SECRETS["user"], SECRETS["password"], *SECRETS["verification_secrets"].values()]:
            assert value not in serialized


@pytest.mark.parametrize("kwargs", [{"activity": False}, {"lifecycle": "production"},
                                   {"lifecycle": "unknown"}, {"auth": False}])
@pytest.mark.parametrize("method", ["POST", "GET"])
async def test_activity_blocks_all_actions_before_network(lab, kwargs, method):
    async with context(lab, policy(method=method), **kwargs) as (ctx, rec, target):
        result = await authpolicy.run(ctx)
        assert result.counts["blocked"] == 1
        assert not target.hits and not rec.rows


@pytest.mark.parametrize("change", [
    lambda p: p.update(disposable=False),
    lambda p: p.update(controlled_delivery=False),
    lambda p: p.update(schema="other"),
    lambda p: p.update(method="auth.default_creds"),
    lambda p: p.update(extra="untrusted"),
    lambda p: p.update(cases=p["cases"] * 13),
    lambda p: p["cases"][0]["attempt"]["fields"].update(password={"literal": "raw-password"}),
    lambda p: p["cases"][0]["attempt"].update(url="http://127.0.0.1:1/side-effect"),
    lambda p: p["cases"][0]["attempt"].update(url="https://outside.invalid/action"),
    lambda p: p["cases"][0]["attempt"].update(url="/action?password=raw-secret"),
    lambda p: p["cases"][0].update(principal_field="uses"),
    lambda p: p["cases"][0].update(kind="spray"),
])
async def test_strict_policy_rejected_without_io(lab, change):
    owner = policy()
    change(owner)
    async with context(lab, owner) as (ctx, rec, target):
        result = await authpolicy.run(ctx)
        assert result.counts["blocked"] == 1
        assert not target.hits and not rec.rows


async def test_params_are_never_an_owner_policy(lab):
    async with context(lab) as (ctx, rec, target):
        ctx.owner_policy = None
        ctx.params = {"policy": policy(mode="vulnerable")}
        result = await authpolicy.run(ctx)
        assert result.counts["blocked"] == 1 and not target.hits


@pytest.mark.parametrize("flag,expected", [
    ("no_effect", "inconclusive"), ("bad_principal", "inconclusive"),
    ("public_proof", "inconclusive"), ("control_broken", "inconclusive"),
    ("no_messages", "inconclusive"), ("uncontrolled", "blocked"),
    ("fail_reset", "inconclusive"), ("hidden_messages", "inconclusive"),
])
async def test_independent_evidence_failures_never_become_violations(lab, flag, expected):
    async with context(lab, policy("mfa_enrollment", "vulnerable")) as (ctx, rec, target):
        setattr(target, flag, True)
        result = await authpolicy.run(ctx)
        assert result.counts[expected] == 1, result.observations
        assert result.counts["violation"] == result.counts["secure_control"] == 0
        if flag in {"bad_principal", "public_proof", "uncontrolled"}:
            assert not any(h[1].endswith("/apply") for h in target.hits)
        if flag == "fail_reset":
            assert "cleanup required" in result.observations[0].facts["reason"]


@pytest.mark.parametrize("missing", ["credentials", "factor", "session", "clock"])
async def test_missing_capability_remains_explicit_and_makes_no_request(lab, missing):
    owner = policy("otp_expiry")
    if missing == "clock":
        del owner["cases"][0]["clock"]
    async with context(lab, owner) as (ctx, rec, target):
        if missing == "credentials":
            ctx.account_credentials = None
        elif missing == "factor":
            ctx.account_credentials = lambda _: parse_login_secret(json.dumps({
                "user": fixture.USER, "password": fixture.PASSWORD}))
        elif missing == "session":
            ctx.owner_policy["cases"][0]["account"] = "missing"
        result = await authpolicy.run(ctx)
        assert result.counts["inconclusive"] == 1
        assert not target.hits


async def test_real_get_actions_are_guarded_and_reset(lab):
    async with context(lab, policy("password_change", "vulnerable", "GET")) as (ctx, rec, target):
        result = await authpolicy.run(ctx)
        assert result.counts["violation"] == 1
        assert [m for m, p in target.hits if p.endswith("/apply")] == ["GET", "GET"]
        assert fixture.PASSWORD not in json.dumps(rec.rows)


async def test_guard_itself_blocks_get_mutation_when_activity_removed(lab):
    async with context(lab, activity=False) as (ctx, rec, target):
        with pytest.raises(ScopeViolation):
            await ctx.http.request("GET", ctx.base_url + "vulnerable/password/apply",
                                   state_changing=True, session="alice", follow=False)
        assert not target.hits


async def test_source_configuration_gaps_are_separate_from_default_pairs(lab):
    async with context(lab) as (ctx, rec, target):
        result = await authpolicy.run(ctx)
        gap = result.observations[-1].facts
        assert set(gap["review_gaps"]) == {"breached_passwords", "password_storage",
            "secret_generation", "anti_automation", "default_account_inventory"}
        assert gap["state"] == "inconclusive"
        assert all("admin" not in (r["request"] or "") for r in rec.rows)


async def test_tiny_unredactable_secret_stays_unresolved_without_io(lab):
    async with context(lab, policy("password_change")) as (ctx, rec, target):
        ctx.account_credentials = lambda _: parse_login_secret(json.dumps({**SECRETS, "password": "abc"}))
        result = await authpolicy.run(ctx)
        assert result.counts["inconclusive"] == 1
        assert "safely registered" in result.observations[0].facts["reason"]
        assert not target.hits and not rec.rows


@pytest.mark.parametrize("mode,kind,expected", [
    ("replay_only", "otp_replay", "violation"),
    ("replay_only", "otp_expiry", "secure_control"),
    ("expiry_only", "otp_replay", "secure_control"),
    ("expiry_only", "otp_expiry", "violation"),
])
async def test_expiry_is_not_mistaken_for_replay(lab, mode, kind, expected):
    async with context(lab, policy(kind, mode)) as (ctx, rec, target):
        result = await authpolicy.run(ctx)
        assert result.counts[expected] == 1, result.observations
        assert target.states[(mode, kind)]["uses"] == 0


async def test_live_second_origin_is_blocked_before_either_target_is_touched(lab):
    second_server, second_url, second_lab = fixture.serve()
    try:
        owner = policy()
        owner["cases"][0]["attempt"]["url"] = second_url + "vulnerable/password/apply"
        async with context(lab, owner) as (ctx, rec, target):
            result = await authpolicy.run(ctx)
            assert result.counts["blocked"] == 1
            assert not target.hits and not second_lab.hits
    finally:
        second_server.should_exit = True


async def test_redirect_action_never_forwards_session_to_live_second_origin(lab):
    second_server, second_url, second_lab = fixture.serve()
    try:
        async with context(lab) as (ctx, rec, target):
            target.redirect_to = second_url + "vulnerable/password/apply"
            result = await authpolicy.run(ctx)
            assert result.counts["inconclusive"] == 1
            assert not second_lab.hits
            assert target.states[("secure", "password")]["uses"] == 0
    finally:
        second_server.should_exit = True


async def test_owner_policy_loader_error_is_not_echoed_or_ignored(lab):
    async with context(lab) as (ctx, rec, target):
        ctx.owner_policy_error = "private-loader-diagnostic"
        result = await authpolicy.run(ctx)
        assert result.counts["blocked"] == 1
        assert "private-loader-diagnostic" not in json.dumps(asdict(result))
        assert not target.hits


async def test_replay_requires_the_same_declared_factor_not_a_different_guess(lab):
    owner = policy("otp_replay")
    owner["cases"][0]["attempt"]["fields"]["factor"] = {"credential": "invalid"}
    async with context(lab, owner) as (ctx, rec, target):
        result = await authpolicy.run(ctx)
        assert result.counts["blocked"] == 1 and not target.hits


async def test_factor_operation_requires_explicit_reference_not_just_a_claim(lab):
    owner = policy("mfa_enrollment")
    del owner["cases"][0]["factor_ref"]
    async with context(lab, owner) as (ctx, rec, target):
        result = await authpolicy.run(ctx)
        assert result.counts["blocked"] == 1 and not target.hits


async def test_200_candidate_without_transition_is_not_authentication(lab):
    async with context(lab, policy(mode="vulnerable")) as (ctx, rec, target):
        target.inert_invalid = True
        result = await authpolicy.run(ctx)
        assert result.counts["inconclusive"] == 1
        assert result.counts["secure_control"] == result.counts["violation"] == 0
        assert len([h for h in target.hits if h[1].endswith("/apply")]) == 2
        assert "response alone" in result.observations[0].facts["reason"]


async def test_final_reset_failure_overrides_violation_and_stops_following_cases(lab):
    owner = policy(mode="vulnerable")
    owner["cases"] += policy("recovery")["cases"]
    async with context(lab, owner) as (ctx, rec, target):
        target.fail_reset_after = 3
        result = await authpolicy.run(ctx)
        assert result.counts["cases"] == result.counts["inconclusive"] == 1
        assert result.counts["violation"] == 0
        assert "cleanup required" in result.observations[0].facts["reason"]
        assert target.states[("vulnerable", "password")]["changed"] is True
        assert not any("/recovery/" in path for _, path in target.hits)


async def test_parsed_login_pair_without_verification_map_remains_usable(lab):
    owner = policy()
    case = owner["cases"][0]
    case["control"]["fields"] = {"password": {"credential": "password"},
                                 "user": {"credential": "user"}}
    case["attempt"]["fields"] = {}
    async with context(lab, owner) as (ctx, rec, target):
        ctx.account_credentials = lambda _: parse_login_secret(json.dumps({
            "user": fixture.USER, "password": fixture.PASSWORD}))
        result = await authpolicy.run(ctx)
        assert result.counts["secure_control"] == 1
        assert target.states[("secure", "password")]["uses"] == 0


@pytest.mark.parametrize("name", ["login_url", "user_field", "password_field", "method", "body"])
async def test_parsed_login_hints_are_not_credential_sources(lab, name):
    owner = policy()
    owner["cases"][0]["attempt"]["fields"]["password"] = {"credential": name}
    async with context(lab, owner) as (ctx, rec, target):
        ctx.account_credentials = lambda _: parse_login_secret(json.dumps({**SECRETS,
            "login_url": "/login", "user_field": "username", "password_field": "password",
            "method": "POST", "body": "json"}))
        result = await authpolicy.run(ctx)
        assert result.counts["inconclusive"] == 1
        assert "missing factor or credential reference" in result.observations[0].facts["reason"]
        assert not target.hits and not rec.rows


async def test_unknown_top_level_factor_is_not_an_intake_backdoor(lab):
    async with context(lab, policy("mfa_enrollment")) as (ctx, rec, target):
        ctx.account_credentials = lambda _: parse_login_secret(json.dumps({
            "user": fixture.USER, "password": fixture.PASSWORD, "factor": fixture.FACTOR}))
        result = await authpolicy.run(ctx)
        assert result.counts["inconclusive"] == 1
        assert "missing factor in verification secrets" in result.observations[0].facts["reason"]
        assert not target.hits and not rec.rows


@pytest.mark.parametrize("kind", ["otp_replay", "mfa_enrollment", "password_change"])
async def test_actual_intake_nested_secrets_reach_guarded_target_and_are_redacted(lab, kind):
    async with context(lab, policy(kind)) as (ctx, rec, target):
        parsed = ctx.account_credentials("alice")
        assert parsed["verification_secrets"] == SECRETS["verification_secrets"]
        assert parsed["verification_secrets"]["otp"].isdigit()
        assert len(parsed["verification_secrets"]["otp"]) == 6
        result = await authpolicy.run(ctx)
        assert result.counts["secure_control"] == 1
        serialized = json.dumps(rec.rows) + json.dumps(asdict(result)) + json.dumps(ctx.owner_policy)
        for value in parsed["verification_secrets"].values():
            assert value not in serialized
