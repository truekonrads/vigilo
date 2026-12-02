"""Inert marker execution through real Chromium and the recorded HTTP guard."""
import json

import pytest

from src.greybox_web.tools import get as get_tool
from tests.greybox_web.fixtures.browserinjection_app import Target
from tests.greybox_web.test_browser_capability import _ctx, _close

pytestmark = pytest.mark.slow
METHOD = "browser.injection_policy"


@pytest.fixture
def target():
    target = Target()
    server, thread, base = target.serve()
    yield target, base
    server.should_exit = True
    thread.join(3)


def case(base, kind="dom", mode="vulnerable", source="query"):
    c = {"id": "synthetic-record", "kind": kind, "session": "anon",
         "target_url": f"{base}/{kind}/{mode}", "control_url": f"{base}/{kind}/control",
         "sink_selector": "#sink", "disposable": True}
    if kind == "dom":
        c.update(source=source, parameter="value")
    else:
        c.update(read_url=base + "/record", write_url=base + "/write", field="value",
                 match={"id": "sample"})
    return c


async def execute(target, c, *, activity=True, owner=True, extra=(), cancel=False):
    obj, base = target
    ctx, rec, client = _ctx(base, run_id="inert-browser", extra_scope={
        "activity": {"state_changing": activity, "resource_lifecycle":
                     "disposable_resettable" if activity else "unknown"}})
    ctx.http = client.bind(METHOD)
    policy = {"schema": "vigilo.asvs.verification/1", "method": METHOD, "cases": [c, *extra]}
    ctx.owner_policy = policy if owner else None
    ctx.params = {"owner_policy": policy, "session": "untrusted-override"}
    if cancel:
        obj.on_view = lambda: setattr(client.budget, "cancelled", True)
    try:
        assert get_tool(METHOD) is not None
        result = await get_tool(METHOD).run(ctx)
        facts = result.observations[0].facts
        assert facts["requirement_verdict"] == "not_assessed"
        assert not result.findings
        assert "original synthetic value" not in json.dumps(facts)
        return facts["cases"], rec.rows
    finally:
        await _close(ctx.run_id, client)


@pytest.mark.parametrize("source", ["query", "fragment"])
@pytest.mark.parametrize("mode,outcome", [("vulnerable", "execution_observed"),
    ("secure", "no_execution_observed"), ("unrelated", "unresolved"),
    ("elsewhere", "no_execution_observed")])
async def test_declared_dom_sink_execution_is_not_reflection(target, source, mode, outcome):
    rows, traffic = await execute(target, case(target[1], mode=mode, source=source))
    assert rows[0]["outcome"] == outcome, rows
    assert rows[0]["control"]["execution_observed"] is False
    assert rows[0]["control"]["marker_in_sink"] is True
    if outcome != "unresolved":
        assert rows[0]["target"]["execution_observed"] is (mode == "vulnerable")
    assert traffic and all(r.tool == METHOD for r in traffic)
    assert all(r.method == "GET" for r in traffic)


@pytest.mark.parametrize("mode,outcome", [("vulnerable", "execution_observed"),
    ("secure", "no_execution_observed"), ("failure", "unresolved")])
async def test_stored_execution_independent_readback_and_cleanup(target, mode, outcome):
    obj, base = target
    rows, traffic = await execute(target, case(base, "stored", mode))
    assert rows[0]["outcome"] == outcome, rows
    assert rows[0]["stored_readback_verified"] is True
    assert rows[0]["reset_verified"] is True
    assert obj.records == {"sample": "original synthetic value", "unrelated": "do not change"}
    assert sum(r.method == "PATCH" for r in traffic) == 2
    assert traffic[-1].method == "GET" and traffic[-1].url == base + "/record"


@pytest.mark.parametrize("cancel", [False, True])
async def test_uncertain_reset_stops_remaining_writes(target, cancel):
    obj, base = target
    obj.break_reset = not cancel
    rows, _ = await execute(target, case(base, "stored"),
                            extra=[case(base, "stored", "secure")], cancel=cancel)
    assert rows[0]["outcome"] == "unresolved", rows
    assert rows[0]["reset_verified"] is False
    assert "stopped" in rows[1]["gap"]
    assert sum(method == "PATCH" for method, _ in obj.hits) == (1 if cancel else 2)


@pytest.mark.parametrize("failure", ["unreviewed", "activity", "scope", "https", "session",
    "script", "identity", "same-url", "match"])
async def test_invalid_or_unreviewed_cases_do_not_contact_target(target, failure):
    obj, base = target
    c = case(base, "stored")
    if failure == "scope":
        c["read_url"] = "http://other.invalid/record"
    if failure == "https":
        c["target_url"] = c["target_url"].replace("http:", "https:")
    if failure == "session":
        c["session"] = "unknown"
    if failure == "script":
        c["script"] = "alert(1)"
    if failure == "identity":
        c["field"] = "id"
    if failure == "same-url":
        c["control_url"] = c["target_url"]
    if failure == "match":
        c["match"] = {}
    rows, traffic = await execute(target, c, activity=failure != "activity",
                                  owner=failure != "unreviewed")
    assert rows[0]["outcome"] == "unresolved"
    assert not traffic and not obj.hits
