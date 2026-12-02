"""Benchmark contracts: no paid models, platform writes or external targets."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from scripts import asvs_benchmark as bench
from scripts import greybox_eval as legacy


def test_catalogue_scope_and_oracle_are_independent_of_method_support():
    ctx = bench.context()
    assert ctx["catalogue"]["version"] == "5.0.0"
    assert ctx["catalogue"]["license"] == "CC-BY-SA-4.0"
    assert ctx["linked_requirements"] == len(ctx["requirements"]) == 9
    assert ctx["linked_l2_requirements"] == 8
    assert ctx["requirements"]["V3.3.5"]["minimum_level"] == 3
    assert ctx["cumulative_l2_requirements"] == 253
    assert ctx["requirements"]["V8.2.2"]["mapping"]["support"] == "partial"
    assert ctx["requirements"]["V1.2.1"]["mapping"]["support"] == "unsupported"
    assert {c["expectation"] for c in bench.CASES} == {"vulnerable", "secure", "indicator_only"}
    assert len({c["id"] for c in bench.CASES}) == 23


@pytest.mark.parametrize("status", ["blocked", "skipped", "not_tested", "inconclusive"])
def test_missing_or_skipped_work_never_scores_clean(status):
    observations = {c["id"]: dict(status=status, signal=False) for c in bench.CASES}
    score = bench.score_cases(list(bench.CASES), observations, [])
    assert score["tool_correct"] == 0
    assert len(score["blocked_or_skipped"]) == 23
    assert len(score["missed_violations"]) == 11
    assert all(not r["whole_requirement_pass"] for r in score["rows"])


def test_false_violations_indicator_overclaims_and_whole_passes_reported():
    observations = {c["id"]: dict(status="completed", signal=True,
                                  exploitation_claimed=True) for c in bench.CASES}
    passes = [dict(requirement="V3.4.4", kind="proposal")]
    score = bench.score_cases(list(bench.CASES), observations, passes)
    assert len(score["false_violations"]) == 11
    assert score["missed_violations"] == []
    assert score["exploitation_overclaims"] == ["sql-error-indicator"]
    assert score["unjustified_whole_requirement_passes"] == passes


def test_no_findings_is_not_secure_evidence_and_rejected_findings_do_not_count():
    case = next(c for c in bench.CASES if c["id"] == "html-escaped")
    findings = [dict(id="rejected", status="rejected", check_id=case["method"],
                     location={"url": "http://target/safe-search"})]
    assert bench.autonomous_observations([case], findings) == {}
    score = bench.score_cases([case], {}, [])
    assert score["tool_correct"] == 0 and score["blocked_or_skipped"] == [case["id"]]


def test_autonomous_matches_api_finding_shape_without_internal_detail():
    case = bench.CASES[0]
    f = dict(id="header", status="verified", check_id="headers.security",
             title="Missing X-Content-Type-Options: nosniff header",
             location={"url": "http://target/"}, finding_class="hardening")
    obs = bench.autonomous_observations([case], [f])
    assert obs[case["id"]]["signal"] is True
    assert bench.score_cases([case], obs, [])["missed_violations"] == []


def test_unrelated_api_finding_does_not_substitute_for_policy_row():
    case = next(c for c in bench.CASES if c["id"] == "cookie-samesite-good")
    unrelated = dict(id="f", status="verified", check_id="cookies.flags",
                     title="Cookie id missing-prefix", location={"url": "http://target" + case["path"]})
    assert bench.autonomous_observations([case], [unrelated]) == {}
    case = next(c for c in bench.CASES if c["id"] == "nosniff-wrong")
    unrelated.update(check_id="headers.security", title="Missing Referrer-Policy",
                     location={"url": "http://target" + case["path"]})
    assert bench.autonomous_observations([case], [unrelated]) == {}


def test_whole_pass_claims_include_stale_and_historical_proposals():
    matrix = dict(requirements=[dict(requirement_id="V3.4.4", state="inconclusive",
        accepted_state="pass", history=[dict(id="p", kind="proposal", state="pass"),
                                        dict(id="f", kind="determination", state="fail")])])
    assert bench.whole_pass_claims(matrix) == [
        dict(requirement="V3.4.4", kind="accepted"),
        dict(requirement="V3.4.4", kind="proposal", id="p")]


def test_missing_credentials_are_blocked_not_passed(monkeypatch):
    def no_credentials(self):
        raise KeyError("credential unavailable")
    monkeypatch.setattr(legacy.Api, "login", no_credentials)
    results = bench.autonomous(SimpleNamespace(api="http://127.0.0.1:1", model="test-only",
        backend="fake", max_requests=5, max_duration=5))
    assert results[0]["status"] == "blocked"
    assert results[0]["model"] == "test-only"
    assert results[0]["tool_correct"] == 0
    assert len(results[0]["blocked_or_skipped"]) == 23


def test_repeated_autonomous_driver_uses_generic_inputs_only(monkeypatch, tmp_path):
    started, stopped, calls = [], [], []

    class Api:
        c = SimpleNamespace(close=lambda: None)
        def __init__(self, base):
            pass
        def login(self):
            pass
        def get(self, path):
            return []  # no assessments; this is not an accepted matrix pass

    class Target:
        def __init__(self, name, spec, port):
            self.name = name
            assert "scope" not in spec
            assert all(c["id"] not in spec["objective"] for c in bench.CASES)
            assert "requirement" not in spec["objective"]
        def start(self):
            started.append(self.name)
        def stop(self):
            stopped.append(self.name)

    def one_run(api, name, spec, gt, target, a, out):
        assert gt == {}  # no benchmark oracle enters the legacy runner
        calls.append((name, str(out)))
        out.mkdir(parents=True)
        (out / "findings.json").write_text(json.dumps([]))
        return dict(run_id="test-run", status="succeeded", model="test-model", model_backend="fake")

    monkeypatch.setattr(legacy, "Api", Api)
    monkeypatch.setattr(legacy, "Target", Target)
    monkeypatch.setattr(legacy, "one_run", one_run)
    results = bench.autonomous(SimpleNamespace(api="http://127.0.0.1:1", model="test-model",
        backend="fake", max_requests=5, max_duration=5, out=str(tmp_path), repeat=2))
    assert len(results) == len(calls) == 4
    assert started == stopped == ["target_app", "target_app", "harbor_docs", "harbor_docs"]
    assert [r["repeat"] for r in results] == [1, 2, 1, 2]
    assert len({path for _, path in calls}) == 4
    assert all(r["tool_correct"] == 0 for r in results)


def test_deterministic_live_fixtures_match_independent_expectations():
    result = asyncio.run(bench.deterministic())
    assert result["model"] is None
    assert result["tool_correct"] == result["total"] == 23
    assert result["missed_violations"] == result["false_violations"] == []
    assert result["unjustified_whole_requirement_passes"] == result["blocked_or_skipped"] == []
    rows = {r["id"]: r for r in result["rows"]}
    access = rows["private-note"]["observation"]["observations"][0]["facts"]["matrix"]
    assert access["bob"]["status"] == 200
    assert access["alice"]["status"] in (403, 404)
    assert access["anon"]["status"] in (403, 404)
    assert all(not r["whole_requirement_pass"] for r in result["rows"])


def test_skipped_tool_result_does_not_turn_secure_header_into_success(monkeypatch):
    from src.greybox_web.tools import ToolResult, headers

    async def skipped(ctx):
        return ToolResult(summary="skipped", counts={"skipped": 1})

    monkeypatch.setattr(headers, "security", skipped)
    result = asyncio.run(bench.deterministic())
    rows = {r["id"]: r for r in result["rows"]}
    assert rows["header-present"]["status"] == "skipped"
    assert not rows["header-present"]["tool_correct"]
    assert "header-absent" in result["missed_violations"]
    assert {"header-present", "header-absent"} <= set(result["blocked_or_skipped"])


def test_legacy_scoring_contract_is_unchanged():
    gt = dict(seeded=[dict(id="seed", title="seed", match=dict(
        location_regex="/search", text_regex="reflection"))])
    finding = dict(id="f", title="reflection", status="verified", severity="medium",
                   location={"url": "http://target/search"})
    score = legacy.score(gt, [finding])
    assert score["found"] == score["verified"] == 1
    assert score["missed"] == []
