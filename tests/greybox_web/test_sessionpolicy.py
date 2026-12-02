from __future__ import annotations

import copy
import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
from urllib.parse import urlsplit

import pytest

from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy
from src.greybox_web.scope import ScopePolicy
from src.greybox_web.tools import ToolContext
from src.greybox_web.tools.sessionpolicy import KINDS, run
from tests.greybox_web.fixtures.sessionpolicy_target import serve


def policy(kind="logout", method="POST"):
    case = {"id": "bounded-case", "kind": kind, "affected": "old", "control": "control",
            "probe": {"path": "/protected", "marker_key": "resource", "marker_value": "synthetic"}}
    case["reset"] = {"path": "/reset", "session": "actor", "readback_path": "/baseline",
                     "local_test_harness": True, "expected": {
                         "enabled": True, "factor_version": 1, "logins": 0, "logouts": 0, "changes": 0,
                         "clock": 0, "active_sessions": 5, "password_baseline": True, "grants": 0, "challenges": 0}}
    if kind in ("idle_timeout", "absolute_timeout"):
        case.update(clock={"path": "/clock", "session": "actor", "local_test_harness": True},
                    boundary_seconds=10, boundary_session="boundary")
    elif kind != "inventory":
        case["event"] = {"path": "/event", "session": "actor", "method": method, "status": 200}
    return {"schema": "vigilo.asvs.verification/1", "method": "session.policy",
            "disposable": True, "cases": [case]}


class Recorder:
    def __init__(self):
        self.rows = []

    async def record(self, ex):
        self.rows.append(ex)
        return len(self.rows)


@asynccontextmanager
async def context(target, url, owner_policy=None, **scope_overrides):
    data = {"allowed_hosts": ["127.0.0.1"], "allowed_schemes": ["http"],
            "allowed_ports": [urlsplit(url).port], "path_prefixes": ["/"],
            "activity": {"state_changing": True, "resource_lifecycle": "disposable_resettable"},
            **scope_overrides}
    scope = ScopePolicy.from_dict(data)
    recorder = Recorder()
    client = GuardedHttpClient(scope=scope, budget=Budget(100, 30),
                               policy=NetPolicy(allow_private=True), rate_limit_rps=10000,
                               recorder=recorder)
    for name, token in target.material.items():
        client.establish_session(name, None if target.bearer else "sid=" + token,
                                 "Bearer " + token if target.bearer else None)
    ctx = ToolContext(http=client.bind("session.policy"), base_url=url, scope=scope,
                      limits={}, params={}, owner_policy=owner_policy)
    secrets = {"member": {"user": "member", "password": target.password},
               "replacement": {"user": "member", "password": target.replacement}}
    ctx.account_credentials = lambda label: secrets.get(label)
    try:
        yield ctx, client, recorder
    finally:
        await client.aclose()


def case_state(result):
    return next(o.facts["state"] for o in result.observations if o.facts["case_id"] == "bounded-case")


@pytest.mark.parametrize("kind", ["login_rotation", "logout", "account_disable", "factor_change",
                                  "termination", "concurrency"])
@pytest.mark.parametrize("bearer", [False, True])
@pytest.mark.parametrize("secure", [False, True])
async def test_lifecycle_frozen_replay(kind, bearer, secure):
    with serve(secure=secure, bearer=bearer) as (target, url):
        async with context(target, url, policy(kind)) as (ctx, client, recorder):
            before = copy.deepcopy(client.identity_state())
            result = await run(ctx)
            assert case_state(result) == ("satisfied" if secure else "violated")
            assert result.counts["unresolved"] == 9
            assert client.identity_state() == before  # cookie clearing is NOT revocation
            assert [r for r in target.requests if r[1] not in ("/reset", "/baseline")] == [("GET", "/protected", "old"),
                                       ("GET", "/protected", "control"),
                                       ("GET", "/protected", None),
                                       ("POST", "/event", "actor"),
                                       ("GET", "/protected", "old"),
                                       ("GET", "/protected", "control"),
                                       ("GET", "/protected", None)]
            assert len(recorder.rows) == 10
            assert all(not o.facts["whole_requirement_pass"] for o in result.observations)
            assert all(token not in repr(asdict(result)) for token in target.material.values())


@pytest.mark.parametrize("kind", ["idle_timeout", "absolute_timeout"])
@pytest.mark.parametrize("bearer", [False, True])
@pytest.mark.parametrize("secure", [False, True])
async def test_exact_local_clock_boundaries(kind, bearer, secure):
    with serve(secure=secure, bearer=bearer, timeout=kind) as (target, url):
        async with context(target, url, policy(kind)) as (ctx, _, recorder):
            result = await run(ctx)
            assert case_state(result) == ("satisfied" if secure else "violated")
            assert target.experiments[-1]["clock"] == 10
            assert target.now == 0
            clock = [row for row in recorder.rows if row.url.endswith("/clock")]
            assert [row.request_body for row in clock] == [
                '{"advance_seconds": 0}', '{"advance_seconds": 9}', '{"advance_seconds": 1}']
            expected_activity = 9 if kind == "absolute_timeout" and secure else 10
            assert target.experiments[-1]["activity"]["old"] == expected_activity


@pytest.mark.parametrize("overrides", [
    {"allow_auth_testing": False},
    {"activity": {"state_changing": False, "resource_lifecycle": "disposable_resettable"}},
    {"activity": {"state_changing": True, "resource_lifecycle": "unknown"}},
    {"activity": {"state_changing": True, "resource_lifecycle": "disposable"}},
    {"excluded_paths": ["/event"]},
])
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_denials_prevent_every_request(overrides, method):
    with serve() as (target, url):
        async with context(target, url, policy(method=method), **overrides) as (ctx, _, _rec):
            assert case_state(await run(ctx)) == "unresolved"
            assert target.requests == []


@pytest.mark.parametrize("change", [
    lambda p: p.update(disposable=False),
    lambda p: p["cases"][0]["event"].update(path="https://evil.test/event"),
    lambda p: p["cases"][0]["event"].update(password="secret"),
    lambda p: p["cases"][0]["event"].update(path="/event?token=secret"),
    lambda p: p["cases"].append(copy.deepcopy(p["cases"][0])),
    lambda p: p["cases"][0].update(affected="missing"),
])
async def test_strict_bounded_policy_and_missing_capabilities(change):
    p = policy()
    change(p)
    with serve() as (target, url):
        async with context(target, url, p) as (ctx, _, _rec):
            result = await run(ctx)
            assert result.counts["satisfied"] == result.counts["violated"] == 0
            assert target.requests == []


async def test_params_policy_never_trusted():
    with serve() as (target, url):
        async with context(target, url) as (ctx, _, _rec):
            ctx.params = {"owner_policy": policy(), "policy": policy()}
            result = await run(ctx)
            assert result.counts == {"satisfied": 0, "violated": 0, "unresolved": len(KINDS)}
            assert target.requests == []


@pytest.mark.parametrize("options", [{"break_control": True}, {"bad_event": True}, {"public": True}])
async def test_failed_event_or_independent_control_is_unresolved(options):
    with serve(**options) as (target, url):
        async with context(target, url, policy()) as (ctx, _, _rec):
            assert case_state(await run(ctx)) == "unresolved"
            if options.get("public"):
                assert not any(path == "/event" for _, path, _ in target.requests)


@pytest.mark.parametrize("kind", ["inventory", "reauthentication"])
async def test_inventory_and_reauth_require_declared_workflow_capabilities(kind):
    with serve() as (target, url):
        async with context(target, url, policy(kind)) as (ctx, _, _rec):
            result = await run(ctx)
            assert case_state(result) == "unresolved"
            assert target.requests == []


@pytest.mark.parametrize("change", [
    lambda p: p["cases"][0]["clock"].update(local_test_harness=False),
    lambda p: p["cases"][0].update(boundary_seconds=86401),
    lambda p: p["cases"][0].update(boundary_session="old"),
])
async def test_clock_capability_denials(change):
    p = policy("idle_timeout")
    change(p)
    with serve(timeout="idle_timeout") as (target, url):
        async with context(target, url, p) as (ctx, _, _rec):
            result = await run(ctx)
            assert result.counts["satisfied"] == 0
            assert target.requests == []


async def test_nonfresh_clock_epoch_is_unresolved_not_timeout_violation():
    with serve(timeout="absolute_timeout") as (target, url):
        target.now = 4
        async with context(target, url, policy("absolute_timeout")) as (ctx, _, _rec):
            assert case_state(await run(ctx)) == "unresolved"
            assert target.requests == [("GET", "/baseline", "actor")]


async def test_get_lifecycle_event_is_explicitly_authorized():
    with serve() as (target, url):
        async with context(target, url, policy(method="GET")) as (ctx, _, _rec):
            assert case_state(await run(ctx)) == "satisfied"
            assert ("GET", "/event", "actor") in target.requests


async def test_owner_resolution_error_blocks_even_populated_policy_without_echoing_error():
    with serve() as (target, url):
        async with context(target, url, policy()) as (ctx, _, _rec):
            ctx.owner_policy_error = "untrusted-resolution-diagnostic"
            ctx.params = {"assessment_id": "untrusted", "policy_id": "untrusted",
                          "policy_sha256": "untrusted"}
            result = await run(ctx)
            assert result.counts == {"satisfied": 0, "violated": 0, "unresolved": len(KINDS)}
            assert "untrusted-resolution-diagnostic" not in repr(asdict(result))
            assert target.requests == []


def workflow_policy(kind):
    p = policy()
    c = p["cases"][0]
    c.pop("event")
    c["kind"] = kind
    before = {"enabled": True, "factor_version": 1, "logins": 0, "logouts": 0, "changes": 0}
    after = dict(before)
    if kind in ("inventory", "termination", "concurrency"):
        w = {"inventory_path": "/inventory", "expected_sessions": ["old", "peer"], "peer": "peer"}
        if kind == "termination":
            w["operation_path"] = "/terminate"
        elif kind == "concurrency":
            w.update(login_path="/sessions/new", account="member", create_count=2, limit=3)
    elif kind == "reauthentication":
        after["changes"] = 2
        w = {"account": "member", "reauth_path": "/reauth", "action_path": "/sensitive",
             "other_action_path": "/other-sensitive", "clock_path": "/clock",
             "fresh_seconds": 10, "local_test_harness": True,
             "state_path": "/state", "before": before, "after": after, "peer": "peer"}
    else:
        path = {"login_rotation": "/login", "logout": "/logout", "account_disable": "/disable",
                "factor_change": "/factor"}[kind]
        after[{"login_rotation": "logins", "logout": "logouts", "account_disable": "enabled",
               "factor_change": "factor_version"}[kind]] = {
                   "login_rotation": 1, "logout": 1, "account_disable": False, "factor_change": 2}[kind]
        w = {"state_path": "/state", "before": before, "after": after,
             "operation_path": path, "account": "member", "peer": "peer"}
        if kind == "login_rotation":
            w["login_path"] = path
        if kind == "factor_change":
            w.update(replacement_account="replacement", login_path="/sessions/new")
        if kind in ("account_disable", "factor_change"):
            w["verify_login_path"] = path + "/verify-login"
    c["workflow"] = w
    return p


@pytest.mark.parametrize("kind", ["login_rotation", "logout", "account_disable", "factor_change",
                                  "termination", "concurrency"])
@pytest.mark.parametrize("bearer", [False, True])
@pytest.mark.parametrize("secure", [False, True])
async def test_real_lifecycle_inventory_and_issuance_workflows(kind, bearer, secure):
    with serve(secure=secure, bearer=bearer, workflow=True) as (target, url):
        async with context(target, url, workflow_policy(kind)) as (ctx, client, recorder):
            originals = copy.deepcopy(client.identity_state()[0])
            result = await run(ctx)
            assert case_state(result) == ("satisfied" if secure else "violated"), result
            experiment = target.experiments[-1]
            assert target.baseline() == workflow_policy(kind)["cases"][0]["reset"]["expected"]
            assert client.identity_state()[0] == originals
            assert all(client.identity_state()[0][label] == material for label, material in originals.items())
            if kind in ("login_rotation", "factor_change", "concurrency"):
                assert experiment["state"]["logins"] == (2 if kind == "concurrency" else 1)
                assert len(client.sessions()) == len(originals)
                assert any(name == "issued-1" and path == "/protected" for _, path, name in target.requests)
            if kind == "account_disable":
                assert experiment["state"]["enabled"] is False
                assert ("POST", "/disable/verify-login", None) in target.requests
            if kind == "factor_change":
                assert experiment["replacement_used"]
                assert experiment["state"]["factor_version"] == 2
                assert ("POST", "/factor/verify-login", None) in target.requests
            if kind == "logout":
                assert experiment["state"]["logouts"] == 1
            if kind == "termination":
                assert experiment["revoked"] == ({"old"} if secure else set())
                assert ("GET", "/protected", "peer") in target.requests
            if kind == "concurrency" and secure:
                assert experiment["revoked"] == {"old"}
                assert experiment["order"] == ["old", "peer", "issued-1", "issued-2"]
            text = repr(asdict(result))
            assert all(token not in text for token in experiment["material"].values())
            assert target.password not in text and target.replacement not in text
            assert recorder.rows and result.findings == []


@pytest.mark.parametrize("bearer", [False, True])
@pytest.mark.parametrize("fault", [None, "inventory"])
async def test_inventory_compares_independent_expected_sessions(bearer, fault):
    with serve(bearer=bearer, workflow=True, fault=fault) as (target, url):
        async with context(target, url, workflow_policy("inventory")) as (ctx, _, _):
            assert case_state(await run(ctx)) == ("satisfied" if fault is None else "violated")
            assert [path for method, path, _ in target.requests if method == "POST"] == ["/reset"]
            assert target.baseline() == workflow_policy("inventory")["cases"][0]["reset"]["expected"]


@pytest.mark.parametrize("bearer", [False, True])
@pytest.mark.parametrize("fault", [None, "proof", "binding", "freshness", "challenge", "session-binding"])
async def test_fresh_factor_challenge_action_binding_and_exact_freshness(bearer, fault):
    with serve(bearer=bearer, workflow=True, fault=fault) as (target, url):
        async with context(target, url, workflow_policy("reauthentication")) as (ctx, _, _):
            result = await run(ctx)
            assert case_state(result) == ("satisfied" if fault is None else "violated"), result
            experiment = target.experiments[-1]
            assert experiment["clock"] == 10
            assert target.now == 0 and target.state["changes"] == 0
            assert experiment["state"]["changes"] == (3 if fault in ("binding", "freshness", "session-binding") else 2)
            assert sum(path == "/reauth" for _, path, _ in target.requests) == 3
            text = repr(asdict(result))
            assert target.password not in text
            assert all(challenge not in text for challenge in experiment["challenges"].values())


@pytest.mark.parametrize("kind", ["login_rotation", "termination", "concurrency", "reauthentication"])
async def test_workflow_activity_denial_has_no_effects(kind):
    with serve(workflow=True) as (target, url):
        async with context(target, url, workflow_policy(kind), activity={
                "state_changing": False, "resource_lifecycle": "disposable_resettable"}) as (ctx, _, _):
            assert case_state(await run(ctx)) == "unresolved"
            assert target.requests == []


async def test_workflow_missing_credentials_and_bad_state_are_not_success():
    with serve(workflow=True) as (target, url):
        async with context(target, url, workflow_policy("login_rotation")) as (ctx, _, _):
            ctx.account_credentials = None
            assert case_state(await run(ctx)) == "unresolved"
            assert target.state["logins"] == 0
    with serve(workflow=True, fault="state") as (target, url):
        async with context(target, url, workflow_policy("logout")) as (ctx, _, _):
            assert case_state(await run(ctx)) == "unresolved"
            assert target.state["logouts"] == 0


@pytest.mark.parametrize("path", ["/sessions/new", "/other-sensitive", "/reauth", "/clock"])
async def test_all_workflow_endpoints_preflight_scope_before_any_io(path):
    kind = "concurrency" if path == "/sessions/new" else "reauthentication"
    with serve(workflow=True) as (target, url):
        async with context(target, url, workflow_policy(kind), excluded_paths=[path]) as (ctx, _, _):
            assert case_state(await run(ctx)) == "unresolved"
            assert target.requests == []


async def test_sensitive_action_without_challenge_is_a_real_violation():
    with serve(workflow=True, secure=False) as (target, url):
        async with context(target, url, workflow_policy("reauthentication")) as (ctx, _, _):
            assert case_state(await run(ctx)) == "violated"
            assert target.experiments[-1]["state"]["changes"] == 1
            assert target.state["changes"] == 0


async def test_missing_expected_inventory_prevents_targeted_mutation():
    with serve(workflow=True, fault="inventory") as (target, url):
        async with context(target, url, workflow_policy("termination")) as (ctx, _, _):
            assert case_state(await run(ctx)) == "unresolved"
            assert target.revoked == set()
            assert not any(path == "/terminate" for _, path, _ in target.requests)


@pytest.mark.parametrize("kind", ["login_rotation", "logout", "account_disable", "factor_change",
                                  "inventory", "termination", "concurrency", "reauthentication"])
@pytest.mark.parametrize("secure", [False, True])
async def test_explicit_instrument_reset_restores_state_before_fixture_teardown(kind, secure):
    p = workflow_policy(kind)
    with serve(workflow=True, secure=secure, bearer=True) as (target, url):
        async with context(target, url, p) as (ctx, client, recorder):
            original = copy.deepcopy(client.identity_state())
            persisted = []
            client.on_identity_change = lambda: persisted.append(copy.deepcopy(client.identity_state()))
            result = await run(ctx)
            row = next(o for o in result.observations if o.facts["case_id"] == "bounded-case")
            assert row.facts["cleanup"] == "restored"
            assert target.baseline() == p["cases"][0]["reset"]["expected"]
            assert target.password == "fixture-member-password"
            assert target.material == target.original_material
            assert target.revoked == set() and target.order == ["old", "peer"]
            assert client.identity_state() == original
            assert len(target.experiments) == 1  # instrument POST, not context teardown
            assert target.requests[-2:] == [("POST", "/reset", "actor"), ("GET", "/baseline", "actor")]
            if persisted:
                assert persisted[-1] == original
            assert any(r.method == "POST" and r.url.endswith("/reset") for r in recorder.rows)


async def test_ineffective_reset_is_not_success_and_blocks_remaining_mutations():
    p = workflow_policy("factor_change")
    second = workflow_policy("logout")["cases"][0]
    second["id"] = "must-not-run"
    p["cases"].append(second)
    with serve(workflow=True, fault="ineffective-reset") as (target, url):
        async with context(target, url, p) as (ctx, client, _):
            original = copy.deepcopy(client.identity_state())
            result = await run(ctx)
            rows = {o.facts["case_id"]: o.facts for o in result.observations}
            assert rows["bounded-case"]["state"] == "unresolved"
            assert rows["bounded-case"]["cleanup"] == "failed"
            assert rows["bounded-case"]["experiment_state"] == "satisfied"
            assert rows["must-not-run"]["cleanup"] == "blocked"
            assert result.counts["cleanup_failed"] == 1
            assert not any(path == "/logout" for _, path, _ in target.requests)
            assert target.password == target.replacement  # reported, not hidden by teardown
            assert client.identity_state() == original  # temporary guard labels still removed


@pytest.mark.parametrize("interruption", [RuntimeError, asyncio.CancelledError])
async def test_unknown_outcome_and_cancellation_attempt_finally_reset(interruption):
    p = workflow_policy("login_rotation")
    if interruption is asyncio.CancelledError:
        later = copy.deepcopy(p["cases"][0])
        later["id"] = "after-cancellation"
        p["cases"].append(later)
    with serve(workflow=True, bearer=True) as (target, url):
        async with context(target, url, p) as (ctx, client, _):
            original = copy.deepcopy(client.identity_state())
            request = ctx.http.request

            async def interrupted(method, address, **kwargs):
                response = await request(method, address, **kwargs)
                if address.endswith("/protected") and str(kwargs.get("session", "")).startswith("session-policy-"):
                    raise interruption("outcome intentionally unknown after real issuance")
                return response

            ctx.http.request = interrupted
            result = await run(ctx)
            row = next(o.facts for o in result.observations if o.facts["case_id"] == "bounded-case")
            assert row["state"] == "unresolved" and row["cleanup"] == "restored"
            assert target.experiments[-1]["state"]["logins"] == 1
            assert target.baseline() == p["cases"][0]["reset"]["expected"]
            assert client.identity_state() == original
            if interruption is asyncio.CancelledError:
                later = next(o.facts for o in result.observations if o.facts["case_id"] == "after-cancellation")
                assert later["state"] == "unresolved" and later["cleanup"] == "blocked"


@pytest.mark.parametrize("change", [
    lambda p: p["cases"][0].pop("reset"),
    lambda p: p["cases"][0]["reset"].update(session="missing"),
    lambda p: p["cases"][0]["reset"].update(local_test_harness=False),
])
async def test_missing_reset_capability_never_starts_experiment(change):
    p = workflow_policy("account_disable")
    change(p)
    with serve(workflow=True) as (target, url):
        async with context(target, url, p) as (ctx, _, _):
            result = await run(ctx)
            assert result.counts["satisfied"] == result.counts["violated"] == 0
            assert target.requests == []


@pytest.mark.parametrize("excluded", ["/reset", "/baseline"])
async def test_reset_endpoints_preflighted_before_mutations(excluded):
    with serve(workflow=True) as (target, url):
        async with context(target, url, workflow_policy("factor_change"), excluded_paths=[excluded]) as (ctx, _, _):
            assert case_state(await run(ctx)) == "unresolved"
            assert target.requests == []
