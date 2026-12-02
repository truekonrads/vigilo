import pytest

from scripts.defectdojo_import import _safe_url, build_report, convert_finding


def test_verified_finding_maps_to_generic_json():
    finding = {
        "id": "finding-1",
        "status": "verified",
        "title": "Exposed version",
        "severity": "medium",
        "description": "The server exposes its version.",
        "created_at": "2026-12-02T00:00:00Z",
        "cwe": "CWE-200",
        "check_id": "header-disclosure",
        "location": {"url": "https://example.org/a", "parameter": "Server"},
        "affected_locations": [{"url": "https://example.org/b"}],
        "evidence": [{"role": "response", "excerpt": "Server: example/1.0"}],
        "remediation": {"summary": "Remove version details."},
        "references": [{"url": "https://example.org/advisory"}],
    }
    report = build_report([finding], "run-1", "https://vigilo.example")
    item = report["findings"][0]
    assert report["type"] == "Vigilo Greybox"
    assert item["severity"] == "Medium"
    assert item["cwe"] == 200
    assert item["unique_id_from_tool"] == "finding-1"
    assert item["endpoints"] == ["https://example.org/a", "https://example.org/b"]
    assert "Server: example/1.0" in item["description"]
    assert "Remove version details." in item["mitigation"]
    assert "https://vigilo.example/greybox/runs/run-1" in item["references"]


def test_rejects_unverified_findings_and_insecure_remote_api():
    with pytest.raises(ValueError, match="Only verified"):
        convert_finding({"status": "draft"}, "run-1")
    with pytest.raises(ValueError, match="HTTPS"):
        _safe_url("http://example.org:8080")
    assert _safe_url("http://127.0.0.1:8082/") == "http://127.0.0.1:8082"
