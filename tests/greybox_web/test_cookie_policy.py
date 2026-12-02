"""Public tool results and the pure verifier contract, without models or network."""
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from src.greybox_web.netguard import HttpResponse
from src.greybox_web.tools import ToolContext, VERIFY_PARAM_KEYS
from src.greybox_web.tools.cookies import (
    cookie_issue_present, evaluate_set_cookie, flags, parse_set_cookie,
)

URL = "https://example.test/cookies"
GOOD = "__Host-session=secret-value; Secure; HttpOnly; SameSite=Lax; Path=/"


async def run_tool(lines, *, url=URL, **params):
    response = HttpResponse(url=url, status=200,
                            headers=[("Set-Cookie", line) for line in lines],
                            body=b"", truncated=False, exchange_id=17,
                            exchange_ids=[17], elapsed_ms=0)
    calls = []

    async def get(url):
        calls.append(url)
        return response

    ctx = ToolContext(http=SimpleNamespace(get=get), base_url=url, scope=None,
                      limits={}, params={"url": url, **params})
    result = await flags(ctx)
    assert calls == [url]
    for finding in result.findings:
        assert set(finding.verify) <= set(VERIFY_PARAM_KEYS)
        assert any(cookie_issue_present(line, **finding.verify) for line in lines)
        assert finding.observation_key == result.observations[0].key
        assert finding.evidence[0].exchange_id == 17
    return result


def states(result):
    return {row["requirement_id"]: row["state"]
            for row in result.observations[0].facts["asvs"]}


async def test_secure_control_never_establishes_requirement_pass():
    result = await run_tool([GOOD])
    assert result.findings == []
    assert states(result) == {"V3.3.1": "inconclusive", "V3.3.2": "inconclusive",
                              "V3.3.3": "inconclusive", "V3.3.4": "inconclusive",
                              "V3.3.5": "inconclusive"}
    assert "secret-value" not in repr(asdict(result))


@pytest.mark.parametrize("name", ["session", "analytics", "__Secure-session"])
async def test_unknown_purpose_not_guessed_or_trusted_from_params(name):
    line = f"{name}=secret-value; Secure; SameSite=None"
    result = await run_tool([line], purpose="session", script_access=False,
                            interhost_sharing=False, reviewed_policy={"trusted": True})
    assert states(result)["V3.3.2"] == "inconclusive"
    assert states(result)["V3.3.3"] == "inconclusive"
    assert states(result)["V3.3.4"] == "inconclusive"
    assert any(f.verify["expect"] == "missing-httponly" for f in result.findings)


@pytest.mark.parametrize("line,code", [
    ("id=x", "missing-secure"),
    ("id=x; Secure", "missing-prefix"),
    ("__host-id=x; Secure; Path=/", "missing-prefix"),
    ("__secure-id=x; Secure", "missing-prefix"),
    ("__Host-id=x; Secure", "invalid-prefix"),
    ("__Host-id=x; Secure; Path=/else", "invalid-prefix"),
    ("__Host-id=x; Secure; Path=/; Domain=example.test", "invalid-prefix"),
    ("__Host-id=x; Secure; Path=/; Domain", "invalid-prefix"),
    ("__Secure-id=x", "invalid-prefix"),
    ("id=x; SameSite=None", "samesite-none-insecure"),
    ("id=x; SameSite=", "invalid-samesite"),
    ("id=x; SameSite", "invalid-samesite"),
    ('id=x; SameSite="Lax"', "invalid-samesite"),
    ("id=x; SameSite=unknown", "invalid-samesite"),
    ("id=x; Secure=no", "malformed-secure"),
    ("id=x; HttpOnly=no", "malformed-httponly"),
    ("id=x; Path", "malformed-path"),
    ("id=x; Domain=", "malformed-domain"),
    ("secret-value", "malformed-cookie"),
])
async def test_provable_issues_public_results(line, code):
    result = await run_tool([line])
    assert code in {f.verify["expect"] for f in result.findings}
    assert "secret-value" not in repr(asdict(result))


@pytest.mark.parametrize("attr", ["Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Domain=example.test"])
async def test_duplicates_reported_without_resolving_browser_policy(attr):
    result = await run_tool([GOOD + f"; {attr}; {attr}"])
    key = attr.split("=")[0].lower()
    assert f"duplicate-{key}" in {f.verify["expect"] for f in result.findings}
    if key == "samesite":
        assert states(result)["V3.3.2"] == "inconclusive"


async def test_conflicting_samesite_and_path_are_ambiguous():
    result = await run_tool([GOOD + "; SameSite=bad; Path=/other"])
    assert states(result)["V3.3.2"] == "inconclusive"
    assert "invalid-prefix" not in {f.verify["expect"] for f in result.findings}


@pytest.mark.parametrize("line,rid,state", [
    ("id=x; Secure; HttpOnly; SameSite=Lax", "V3.3.1", "fail"),
    ("__Secure-id=x; SameSite=Lax", "V3.3.1", "fail"),
    ("id=x; SameSite=invalid", "V3.3.2", "fail"),
    ("id=x; SameSite=None", "V3.3.2", "fail"),
    ("id=x; Secure; SameSite=None", "V3.3.2", "inconclusive"),
    ("id=x; Secure", "V3.3.2", "inconclusive"),
    ("session=x", "V3.3.4", "inconclusive"),
])
async def test_scoped_semantics_not_general_hardening_verdicts(line, rid, state):
    result = await run_tool([line])
    assert states(result)[rid] == state
    assert not any(row["state"] == "pass" for row in result.observations[0].facts["asvs"])


async def test_case_sensitive_identities_and_all_repeated_headers():
    lines = [GOOD, GOOD.replace("; Secure", ""),
             GOOD.replace("__Host-session", "__Host-Session")]
    result = await run_tool(lines)
    missing = next(f for f in result.findings if f.verify["expect"] == "missing-secure")
    assert not cookie_issue_present(lines[0], **missing.verify)
    assert cookie_issue_present(lines[1], **missing.verify)
    assert not cookie_issue_present(lines[1].replace("session", "Session"), **missing.verify)
    assert {r["header_index"] for r in result.observations[0].facts["asvs"]} == {0, 1, 2}


@pytest.mark.parametrize("size", [4095, 4096, 4097])
async def test_exact_byte_boundary(size):
    line = "a=" + "x" * (size - 1)
    result = await run_tool([line])
    assert ("oversize" in {f.verify["expect"] for f in result.findings}) == (size > 4096)
    assert result.observations[0].facts["evaluations"][0]["name_value_bytes"] == size


async def test_utf8_bytes_not_character_count():
    result = await run_tool(["id=" + "é" * 2048])
    assert states(result)["V3.3.5"] == "fail"


async def test_attribute_values_are_never_evidence():
    result = await run_tool(["id=secret-value; SameSite=attribute-secret; Domain=domain-secret; Secure=flag-secret"])
    for secret in ("secret-value", "attribute-secret", "domain-secret", "flag-secret"):
        assert secret not in repr(asdict(result))


async def test_case_insensitive_attributes_and_samesite():
    result = await run_tool(["__Host-id=x; sEcUrE; HTTPONLY; SameSite=lAx; Path=/"])
    assert not result.findings


async def test_http_reserved_prefix_rejected_and_empty_response_not_pass():
    result = await run_tool([GOOD], url="http://example.test/cookies")
    assert "invalid-prefix" in {f.verify["expect"] for f in result.findings}
    result = await run_tool([])
    assert result.observations[0].facts["asvs"] == []
    assert "unverified" in result.summary


def test_parser_legacy_contract_unchanged_and_verifier_closed_mode():
    assert parse_set_cookie("Session=Secret; Secure; SameSite=Lax") == (
        "session", ["secure", "samesite=lax"])
    assert not cookie_issue_present("id=x", URL, cookie="id", flag="secure",
                                    expect="missing-secure", mode="unknown")
    assert evaluate_set_cookie(GOOD, URL)["cookie"] == "__Host-session"
