"""Response-policy contract, separate from application-wide ASVS determinations."""
from types import SimpleNamespace

import pytest

from src.greybox_web import verify
from src.greybox_web.netguard import HttpResponse
from src.greybox_web.tools import headers


def response(fields, url="https://target.example/page"):
    return HttpResponse(url=url, status=200, headers=fields, body=b"<h1>Fixture</h1>",
                        truncated=False, exchange_id=7, exchange_ids=[7], elapsed_ms=1)


class Http:
    def __init__(self, resp):
        self.resp = resp

    async def get(self, url):
        return self.resp


async def examine(fields, url="https://target.example/page"):
    resp = response(fields, url)
    ctx = SimpleNamespace(http=Http(resp), params={"url": url})
    result = await headers.security(ctx)
    return result, {r["requirement_id"]: r for r in result.observations[0].facts["asvs"]}, ctx


@pytest.mark.parametrize("value,failed", [
    ("max-age=31535999; includeSubDomains", True),
    ("max-age=31536000; includeSubDomains", False),
    ("max-age=31536001", True),
    ("max-age=0; includeSubDomains", True),
    ('max-age="31536000"; includeSubDomains', False),
    ('max-age="31536000; includeSubDomains', True),
    ("max-age=-31536000; includeSubDomains", True),
    ("max-age=31536000; max-age=1; includeSubDomains", True),
    ("max-age=31536000; includeSubDomains=yes", True),
    ("max-age=" + "9" * 5000 + "; includeSubDomains", False),
])
async def test_hsts_l2_boundaries_and_syntax(value, failed):
    result, rows, ctx = await examine([("Strict-Transport-Security", value)])
    assert (rows["V3.4.1"]["state"] == "fail") is failed
    assert all(r["state"] != "pass" for r in rows.values())
    issue = next((f for f in result.findings if f.detail == "policy:V3.4.1"), None)
    assert bool(issue) is failed
    if issue:
        ctx.params = issue.verify
        assert (await verify.VERIFIERS["headers.security"](ctx)).confirmed
        ctx.http.resp = response([("Strict-Transport-Security", "max-age=31536000; includeSubDomains")])
        assert not (await verify.VERIFIERS["headers.security"](ctx)).confirmed


async def test_hsts_uses_first_field_and_does_not_infer_https_from_http():
    fields = [("Strict-Transport-Security", "max-age=1"),
              ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")]
    _, rows, _ = await examine(fields)
    assert rows["V3.4.1"]["state"] == "fail"
    _, rows, _ = await examine(fields[::-1])
    assert rows["V3.4.1"]["state"] == "inconclusive"
    _, rows, _ = await examine(fields, "http://target.example/page")
    assert rows["V3.4.1"]["state"] == "inconclusive"
    assert not rows["V3.4.1"]["checks"]["https"]


@pytest.mark.parametrize("fields,failed", [
    ([("Content-Security-Policy-Report-Only", "default-src 'none'; base-uri 'none'")], True),
    ([("Content-Security-Policy", "default-src *; object-src 'none'; base-uri 'none'")], True),
    ([("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'")], False),
    ([("Content-Security-Policy", "default-src 'none'; base-uri 'none'")], False),
    ([("Content-Security-Policy", "default-src 'none'; base-uri *")], True),
    ([("Content-Security-Policy", "default-src 'none'; base-uri 'none'; script-src-elem *")], True),
    ([("Content-Security-Policy", "default-src 'none'; base-uri 'none'; script-src-attr 'unsafe-inline'")], True),
    ([("Content-Security-Policy", "object-src 'none'; base-uri 'none'; script-src 'nonce-YWJj' 'strict-dynamic' https: 'unsafe-inline'")], False),
    ([("Content-Security-Policy", "default-src *; object-src 'none'; base-uri 'none'"),
      ("Content-Security-Policy", "script-src 'self'")], False),
    ([("Content-Security-Policy", "default-src 'none'; base-uri 'none'"),
      ("Content-Security-Policy", "default-src *")], False),
    ([("Content-Security-Policy", "default-src *; default-src 'none'; base-uri 'none'")], True),
    ([("Content-Security-Policy", "default-src 'none'; default-src *; base-uri 'none'")], False),
    ([("Content-Security-Policy", "default-src *; object-src 'none'; base-uri 'none', script-src 'self'")], False),
    ([("Content-Security-Policy", "default-src https://one.example; base-uri https://one.example"),
      ("Content-Security-Policy", "default-src https://two.example; base-uri https://two.example")], False),
])
async def test_enforcing_csp_intersection_fallback_and_first_directive(fields, failed):
    _, rows, _ = await examine(fields)
    assert (rows["V3.4.3"]["state"] == "fail") is failed
    assert "trust" in rows["V3.4.3"]["reason"]


@pytest.mark.parametrize("fields,failed", [
    ([("X-Content-Type-Options", "sniff")], True),
    ([("X-Content-Type-Options", " NoSnIfF ")], False),
    ([("X-Content-Type-Options", "nosniff"), ("X-Content-Type-Options", "bad")], False),
    ([("X-Content-Type-Options", "bad"), ("X-Content-Type-Options", "nosniff")], True),
    ([("X-Content-Type-Options", "nosniff, bad")], False),
    ([("X-Content-Type-Options", "bad, nosniff")], True),
])
async def test_nosniff_uses_fetch_first_value_semantics(fields, failed):
    result, rows, ctx = await examine(fields)
    assert (rows["V3.4.4"]["state"] == "fail") is failed
    if failed:
        ctx.params = next(f.verify for f in result.findings if f.detail == "policy:V3.4.4")
        assert (await verify.VERIFIERS["headers.security"](ctx)).confirmed


@pytest.mark.parametrize("fields,failed", [
    ([("X-Frame-Options", "DENY")], True),
    ([("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")], True),
    ([("Content-Security-Policy", "default-src 'none'")], True),
    ([("Content-Security-Policy", "report-uri /frame-ancestors")], True),
    ([("Content-Security-Policy", "frame-ancestors *")], True),
    ([("Content-Security-Policy", "frame-ancestors 'none'")], False),
    ([("Content-Security-Policy", "frame-ancestors *"),
      ("Content-Security-Policy", "frame-ancestors 'self'")], False),
])
async def test_xfo_report_only_and_substrings_are_not_asvs_framing(fields, failed):
    _, rows, _ = await examine(fields)
    assert (rows["V3.4.6"]["state"] == "fail") is failed


async def test_valid_response_is_still_unresolved_and_redirect_does_not_verify_origin():
    fields = [("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
              ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
              ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")]
    result, rows, ctx = await examine(fields)
    assert result.findings == []
    assert {r["state"] for r in rows.values()} == {"inconclusive"}
    assert all("other paths" in r["scope"] for r in rows.values())
    ctx.params = {"url": "https://target.example/original", "header": "x-content-type-options", "expect": "V3.4.4"}
    ctx.http.resp = response([])
    assert not (await verify.VERIFIERS["headers.security"](ctx)).confirmed


async def test_cookie_policy_verifier_rechecks_all_headers_without_name_folding():
    from src.greybox_web.tools import cookies
    good = "__Host-sid=first; Secure; HttpOnly; SameSite=Lax; Path=/"
    bad = good.replace("; Secure", "")
    resp = response([("Set-Cookie", good), ("Set-Cookie", bad)])
    ctx = SimpleNamespace(http=Http(resp), params={"url": resp.url})
    result = await cookies.flags(ctx)
    ctx.params = next(f.verify for f in result.findings if f.verify["expect"] == "missing-secure")
    assert (await verify.VERIFIERS["cookies.flags"](ctx)).confirmed
    ctx.http.resp = response([("Set-Cookie", good), ("Set-Cookie", bad.replace("sid=", "SID="))])
    assert not (await verify.VERIFIERS["cookies.flags"](ctx)).confirmed
