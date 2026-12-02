"""Real guarded Chromium: no transport or browser mocks."""
import json

import pytest

from src.greybox_web.tools import browser, browserpolicy
from tests.greybox_web.fixtures.browserpolicy_app import Target
from tests.greybox_web.test_browser_capability import _ctx, _close

pytestmark = pytest.mark.slow


@pytest.fixture(scope="module")
def origins():
    target, second = Target(), Target()
    s1, t1, a = target.serve()
    s2, t2, b = second.serve()
    yield target, second, a, b
    s1.should_exit = s2.should_exit = True
    t1.join(3)
    t2.join(3)


def case(a, b, kind="form", mode="vulnerable"):
    path = {"preflight": "preflight", "cors_read": "cors", "postmessage": "message",
            "storage_logout": "storage", "form": "form"}[kind]
    url = f"{a}/{mode}/{path}"
    c = {"id": "bounded-case", "kind": kind, "session": "anon", "target_url": url,
         "purpose": "sensitive" if kind in {"cors_read", "storage_logout"} else "state_change"}
    if kind != "storage_logout":
        c["origin_url"] = b + "/secure/shell"
    if kind != "cors_read":
        c.update(disposable=True, read_url=url + "/state", reset_url=url + "/reset",
                 field="value", baseline=0, changed=1)
    if kind == "form":
        c["fields"] = {"action": "touch"}
    if kind == "preflight":
        c["payload"] = {"action": "touch"}
    if kind == "cors_read":
        c.update(field="secret", expected="private-browser-record",
                 control_url=a + "/denied/cors")
    if kind == "postmessage":
        c.update(control_url=a + "/secure/shell", message={"action": "touch"})
    if kind == "storage_logout":
        c.update(logout_selector="#logout", items=[
            {"kind": k, "key": v, "purpose": "sensitive"} for k, v in
            [("local", "private"), ("session", "private"),
             ("cache", "/private-cache"), ("dom", "#private")]])
    return c


def policy(c):
    return {"schema": browserpolicy.SCHEMA, "method": browserpolicy.METHOD, "cases": [c]}


async def execute(origins, c, *, activity=True, seed=False, bearer=False, owner=True,
                  extra_cases=()):
    _, _, a, b = origins
    # Both ports are explicitly authorized by the fixture's scope, never added by
    # the method. Shared host but distinct origins exercises browser SOP/CORS.
    ctx, rec, client = _ctx(a + "/", run_id="policy-" + c["kind"] + c.get("id", ""),
                            cookie="sid=unknown-attributes" if seed else None,
                            extra_scope={"allowed_ports": [int(a.rsplit(":", 1)[1]),
                                                           int(b.rsplit(":", 1)[1])],
                                         "activity": {"state_changing": activity,
                                             "resource_lifecycle": "disposable_resettable"
                                             if activity else "unknown"}})
    ctx.http = client.bind("browser.policy")
    ctx.owner_policy = policy(c) if owner else None
    if owner:
        ctx.owner_policy["cases"].extend(extra_cases)
    ctx.params = {"owner_policy": policy(c)}  # deliberately untrusted
    if seed:
        c["session"] = "provided-cookie"
    if bearer:
        ctx.http.establish_session("bearer", None, "Bearer private-token")
        c["session"] = "bearer"
    try:
        if not seed and not bearer:
            ctx.params = {"url": a + "/secure/login", "session": "anon"}
            await browser.visit(ctx)
            ctx.params = {"owner_policy": policy(c)}
        before = len(rec.rows)
        result = await browserpolicy.run(ctx)
        facts = result.observations[0].facts
        serialized = json.dumps(facts)
        for secret in ("private-browser-record", "private-token", "private-dom-value",
                       "private-local-value", "private-session-value", "browser-sensitive-cookie"):
            assert secret not in serialized
        assert not result.findings
        assert facts["requirement_verdict"] == "not_assessed"
        return (facts["cases"] if extra_cases else facts["cases"][0]), rec.rows[before:]
    finally:
        await _close(ctx.run_id, client)


@pytest.mark.parametrize("mode,effect", [("vulnerable", True), ("secure", False)])
async def test_004_simple_form_backend_effect_and_independent_resets(origins, mode, effect):
    target, _, a, b = origins
    c = case(a, b, mode=mode)
    row, traffic = await execute(origins, c)
    assert row["outcome"] == ("violation_observed" if effect else "no_effect_observed"), row
    assert row["backend_effect"] is effect
    assert row["positive_control"] and row["reset_verified"]
    assert target.state[(mode, "form")] == 0
    assert target.resets[(mode, "form")] >= 3
    # Each reset is immediately independently read back through recorded traffic.
    paths = [(r.method, r.url) for r in traffic]
    for i, (method, url) in enumerate(paths):
        if url == c["reset_url"]:
            assert method == "POST" and paths[i + 1] == ("GET", c["read_url"])


@pytest.mark.parametrize("mode,effect", [("vulnerable", True), ("secure", False)])
async def test_004_credentialed_cors_actual_read_not_headers(origins, mode, effect):
    _, _, a, b = origins
    row, traffic = await execute(origins, case(a, b, "cors_read", mode))
    assert row["outcome"] == ("violation_observed" if effect else "no_effect_observed"), row
    assert row["readable"] is effect and row["credentialed_control"]
    assert row["cors_denied_control_readable"] is False
    assert row["anonymous_control"] is False
    denied = [r for r in traffic if r.url == a + "/denied/cors"
              and dict(r.request_headers).get("origin") == b]
    assert denied
    assert all(not any(k.lower() == "access-control-allow-origin" for k, _ in r.response_headers)
               for r in denied)


@pytest.mark.parametrize("mode,effect", [("vulnerable", True), ("secure", False),
                                       ("preflight-only", False)])
async def test_004_native_preflight_denial_or_actual_backend_effect(origins, mode, effect):
    target, _, a, b = origins
    c = case(a, b, "preflight", mode)
    row, traffic = await execute(origins, c)
    assert row["outcome"] == ("violation_observed" if effect else "no_effect_observed"), row
    assert row["preflight_observed"] and row["reset_verified"]
    assert row["backend_effect"] is effect
    cross = [r for r in traffic if r.url == c["target_url"]
             and dict(r.request_headers).get("origin") == b]
    assert any(r.method == "OPTIONS" for r in cross)
    assert any(r.method == "POST" for r in cross) is effect
    assert all(not any(k.lower() == "cookie" for k, _ in r.request_headers)
               for r in cross if r.method == "OPTIONS")
    assert target.state[(mode, "preflight")] == 0


async def test_004_simple_form_bypasses_target_relying_only_on_preflight(origins):
    target, _, a, b = origins
    c = case(a, b, "form", "preflight-only")
    c["target_url"] = a + "/preflight-only/preflight"
    c["read_url"] = c["target_url"] + "/state"
    c["reset_url"] = c["target_url"] + "/reset"
    row, traffic = await execute(origins, c)
    assert row["outcome"] == "violation_observed" and row["backend_effect"], row
    assert row["reset_verified"] and target.state[("preflight-only", "preflight")] == 0
    assert not any(r.method == "OPTIONS" for r in traffic)


@pytest.mark.parametrize("change", ["activity", "owner", "second", "reset", "purpose", "disposable", "script", "session"])
async def test_004_denied_origin_mutation_and_missing_controls_send_nothing(origins, change):
    _, _, a, b = origins
    c = case(a, b)
    if change == "second":
        c["origin_url"] = "http://127.0.0.2:9/"
    if change in {"reset", "purpose", "session"}:
        del c[{"reset": "reset_url", "purpose": "purpose", "session": "session"}[change]]
    if change == "disposable":
        c["disposable"] = False
    if change == "script":
        c["script"] = "fetch('/mutate')"
    row, traffic = await execute(origins, c, activity=change != "activity", owner=change != "owner")
    assert row["outcome"] == "unresolved", row
    assert not traffic


@pytest.mark.parametrize("auth", ["seed", "bearer"])
async def test_004_no_false_cookie_or_injected_bearer_claims(origins, auth):
    _, _, a, b = origins
    row, traffic = await execute(origins, case(a, b), **{auth: True})
    assert row["outcome"] == "unresolved" and not traffic
    assert ("Cookie" if auth == "seed" else "Authorization") in row["gap"]


async def test_004_reset_200_is_not_reset_proof(origins):
    target, _, a, b = origins
    c = case(a, b, mode="broken-reset")
    later = case(a, b, mode="secure")
    later["id"] = "must-not-execute"
    try:
        rows, traffic = await execute(origins, c, extra_cases=[later])
        row = rows[0]
        assert row["outcome"] == "unresolved" and row["reset_verified"] is False, row
        assert "independent reset verification failed" in row["gap"]
        assert target.state[("broken-reset", "form")] == 1
        assert any(r.url == c["read_url"] for r in traffic)
        assert rows[1]["outcome"] == "unresolved" and "further experiments stopped" in rows[1]["gap"]
        assert not any(r.url.startswith(later["target_url"]) for r in traffic)
    finally:
        # This is disposable in-memory fixture cleanup, not a product reset claim.
        target.state[("broken-reset", "form")] = 0


@pytest.mark.parametrize("mode,effect", [("vulnerable", True), ("secure", False)])
async def test_005_postmessage_origin_control_and_backend_reset(origins, mode, effect):
    target, _, a, b = origins
    row, _ = await execute(origins, case(a, b, "postmessage", mode))
    assert row["outcome"] == ("violation_observed" if effect else "no_effect_observed"), row
    assert row["backend_effect"] is effect and row["reset_verified"]
    assert target.state[(mode, "message")] == 0


@pytest.mark.parametrize("mode,effect", [("vulnerable", True), ("secure", False)])
async def test_005_sensitive_storage_cache_dom_logout_clear_not_session_invalidation(origins, mode, effect):
    target, _, a, b = origins
    row, _ = await execute(origins, case(a, b, "storage_logout", mode))
    assert row["outcome"] == ("violation_observed" if effect else "no_effect_observed"), row
    assert row["present_before"] == [True] * 4
    assert row["retained_after"] == [effect] * 4
    assert row["server_session_invalidation"] == "not_assessed"
    assert row["reset_verified"] and target.state[(mode, "storage")] == 0


@pytest.mark.parametrize("kind,change", [("postmessage", "activity"),
    ("postmessage", "control_url"), ("postmessage", "origin_url"),
    ("storage_logout", "activity"), ("storage_logout", "logout_selector"),
    ("storage_logout", "sensitivity")])
async def test_005_missing_control_selector_purpose_or_mutation_optin_is_gap(origins, kind, change):
    _, _, a, b = origins
    c = case(a, b, kind)
    if change in {"control_url", "origin_url", "logout_selector"}:
        del c[change]
    elif change == "sensitivity":
        c["items"][0]["purpose"] = "unknown"
    row, traffic = await execute(origins, c, activity=change != "activity")
    assert row["outcome"] == "unresolved" and not traffic, row
