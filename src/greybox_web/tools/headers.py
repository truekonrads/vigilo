"""Security-header and version-disclosure checks.

Logic ported from the retired legacy CLI pipeline into the guarded tool
interface: one GET of the target URL, then pure response analysis. Payloads are
inert (no payload at all); every request goes through ``ctx.http``.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from src.greybox_web.netguard import HttpResponse, ScopeViolation, TransportFailure
from src.greybox_web.tools import (
    Evidence,
    FindingSpec,
    Observation,
    ToolContext,
    ToolResult,
    excerpt,
    header_excerpt,
)

# (name, title, severity, cwe, reference) — checked for presence/value.
HEADER_CHECKS: tuple[tuple[str, str, str, str, str], ...] = (
    ("content-security-policy", "Content-Security-Policy", "medium", "CWE-693",
     "https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy"),
    ("x-content-type-options", "X-Content-Type-Options: nosniff", "low", "CWE-430",
     "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy", "low", "CWE-200",
     "https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy"),
)

XFO_REF = "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options"
HSTS_REF = "https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"
MDN_SERVER = "https://developer.mozilla.org/docs/Web/HTTP/Headers/Server"

# name with a version suffix, e.g. "DemoServer/1.2.3", "Apache/2.4.52 (Debian)"
VERSION_BANNER = re.compile(r"(?i)^[a-z][a-z0-9 _.-]*/\s*v?[0-9][0-9a-z.\-+_]*")
DISCLOSURE_HEADERS = ("server", "x-powered-by")


def _frame_ancestors(csp: str | None) -> bool:
    return bool(csp) and "frame-ancestors" in csp.lower()


def policy_observations(resp: HttpResponse) -> list[dict]:
    """ASVS L2 minima on ONE response, never an application-wide pass.

    Each enforcing CSP is applied independently; a later policy cannot relax an
    earlier one. Duplicate directives within a policy use the first occurrence.
    Source allowlist trust and necessary embedding still require owner review.
    """
    policies = []
    for value in resp.header_all("content-security-policy"):
        for value in value.split(","):
            directives = {}
            for part in value.split(";"):
                words = part.split()
                if words:
                    directives.setdefault(words[0].lower(), words[1:])
            policies.append(directives)

    def sources(policy, name, *fallbacks):
        for directive in (name, *fallbacks):
            if directive in policy:
                return policy[directive]
        return None

    def denies(values):
        return values is not None and (not values or values == ["'none'"])

    def script_restricted(values):
        if values is None:
            return False
        if denies(values):
            return True
        # Nonces/hashes disable unsafe-inline; strict-dynamic only does so when
        # accompanied by a nonce/hash. This is syntax, not entropy/trust proof.
        keyed = any(re.fullmatch(r"'(?:nonce-|sha(?:256|384|512)-)[A-Za-z0-9+/_=-]+'", v)
                    for v in values)
        if keyed and "'strict-dynamic'" in values:
            return True
        if "'unsafe-inline'" in values and not keyed:
            return False
        return not any(v == "*" or re.fullmatch(r"[A-Za-z][\w+.-]*:", v)
                       for v in values)

    rows = []

    def row(requirement, failed, reason, **checks):
        rows.append(dict(requirement_id=requirement, state="fail" if failed else "inconclusive",
                         reason=reason, checks=checks, url=resp.url,
                         scope="Observed response only; other paths, identities and responses untested."))

    # RFC 6797: only the first STS field is processed; duplicate directives make
    # that field invalid, rather than allowing a later safe value to repair it.
    hsts = resp.header("strict-transport-security")
    attrs = {}
    duplicate = False
    for part in (hsts or "").split(";"):
        name, sep, value = part.strip().partition("=")
        name = name.lower()
        duplicate |= bool(name and name in attrs)
        attrs[name] = value.strip() if sep else None
    age = attrs.get("max-age")
    if age and re.fullmatch(r'"[0-9]+"', age):
        age = age[1:-1]
    valid_age = bool(age and re.fullmatch(r"[0-9]+", age))
    # Bound conversion independently of an attacker-controlled integer length.
    long_enough = valid_age and (len(age.lstrip("0")) > 8 or int(age[-8:]) >= 31536000)
    hsts_ok = bool(hsts is not None and not duplicate and long_enough
                   and "includesubdomains" in attrs and attrs["includesubdomains"] is None)
    https = urlsplit(resp.url).scheme == "https"
    row("V3.4.1", https and not hsts_ok,
        "HTTPS requires valid max-age >=31536000 and includeSubDomains; first HSTS field only."
        if https else "HSTS received over HTTP cannot establish an HTTPS transport policy.",
        https=https, l2_minimum_observed=hsts_ok if https else False)

    object_denied = any(denies(sources(p, "object-src", "default-src")) for p in policies)
    base_denied = any(denies(sources(p, "base-uri")) for p in policies)
    script_elements = any(script_restricted(sources(p, "script-src-elem", "script-src", "default-src"))
                          for p in policies)
    script_attributes = any(script_restricted(sources(p, "script-src-attr", "script-src", "default-src"))
                            for p in policies)
    csp_ok = bool(policies and object_denied and base_denied and script_elements and script_attributes)
    # Different host/scheme/path lists may intersect to an empty set without any
    # individual 'none'. Do not reject that policy as if headers were alternatives.
    # This bounded parser leaves those intersections for browser/manual evidence.
    compound_unknown = len(policies) > 1 and all(
        any(sources(p, *chain) is not None for p in policies)
        for chain in (("object-src", "default-src"), ("base-uri",),
                      ("script-src-elem", "script-src", "default-src"),
                      ("script-src-attr", "script-src", "default-src")))
    row("V3.4.3", not csp_ok and not compound_unknown,
        "Enforcing policies must jointly deny objects/base changes and constrain scripts. "
        "Source trust, nonce generation and policy on other responses require review; report-only is not enforcement. "
        "Unresolved compound source-list intersections require browser/manual evidence.",
        enforcing_policies=len(policies), objects_blocked=object_denied, base_blocked=base_denied,
        script_elements_restricted=script_elements, script_attributes_restricted=script_attributes)

    nosniff = resp.header_all("x-content-type-options")
    # Fetch's determine-nosniff algorithm uses the FIRST comma-separated value,
    # including when repeated field lines have been combined by the transport.
    row("V3.4.4", not nosniff or nosniff[0].split(",", 1)[0].strip().lower() != "nosniff",
        "The first X-Content-Type-Options value must be nosniff; all-response coverage remains untested.")

    frames = [p["frame-ancestors"] for p in policies if "frame-ancestors" in p]
    restricted = any(denies(v) or v and "*" not in v for v in frames)
    row("V3.4.6", not restricted,
        "An enforcing frame-ancestors restriction is required; X-Frame-Options is not an ASVS substitute. "
        "Allowed embedders and necessary exceptions require owner review.",
        enforcing_frame_restriction=bool(restricted))
    return rows


async def security(ctx: ToolContext) -> ToolResult:
    """One finding per missing security header (severity per header)."""
    url = ctx.params["url"]
    resp = await ctx.http.get(url)   # primary URL: transport failures propagate
    headers_line = header_excerpt(resp.headers)
    findings: list[FindingSpec] = []
    missing: list[str] = []
    hints = [{
        "type": "waf_rule",
        "title": "Add the missing security headers at the reverse proxy",
        "content": "Set Content-Security-Policy, X-Content-Type-Options: nosniff, "
                   "X-Frame-Options (or CSP frame-ancestors) and Referrer-Policy on "
                   "every response; add Strict-Transport-Security on https.",
    }]

    def miss(name: str, title: str, severity: str, cwe: str, ref: str,
             note: str) -> None:
        missing.append(name)
        findings.append(FindingSpec(
            check_id="headers.security", detail=f"missing:{name}",
            title=f"Missing {title} header", severity=severity, confidence="high",
            description=f"The response from {url} does not send the {title} header. "
                        f"{note}",
            url=url, method="GET",
            evidence=[Evidence(role="proof", exchange_id=resp.exchange_id,
                               excerpt=excerpt(headers_line) or "(no headers)",
                               note="response headers")],
            verify={"url": url, "header": name, "expect": "absent"},
            # A header is set (or not) by the service, not by the path: "missing CSP"
            # on five pages is one finding naming five locations, not five findings
            # (defect F4). The first sighting keeps the proof.
            identity=f"service:{urlsplit(url).netloc}", occurrence=url,
            cwe=cwe, references=[{"title": f"{title} (MDN)", "url": ref}],
            detection_hints=hints,
            observation_key=f"headers.security|{url}|{name}"))

    for name, title, severity, cwe, ref in HEADER_CHECKS:
        if resp.header(name) is None:
            note = {"content-security-policy":
                    "Without a policy the page can load arbitrary scripts.",
                    "x-content-type-options":
                    "Without nosniff browsers may sniff the content type.",
                    "referrer-policy":
                    "Without a policy full URLs may leak to third parties."}[name]
            miss(name, title, severity, cwe, ref, note)

    if (resp.header("x-frame-options") is None
            and not _frame_ancestors(resp.header("content-security-policy"))):
        miss("x-frame-options", "X-Frame-Options or CSP frame-ancestors", "low",
             "CWE-1021", XFO_REF,
             "The page can be framed, enabling clickjacking.")

    if url.startswith("https://"):
        hsts = resp.header("strict-transport-security")
        if hsts is None:
            miss("strict-transport-security", "Strict-Transport-Security", "medium",
                 "CWE-319", HSTS_REF,
                 "Clients may downgrade the connection to plain http.")

    policy = policy_observations(resp)
    for item in policy:
        if item["state"] != "fail":
            continue
        requirement = item["requirement_id"]
        name = {"V3.4.1": "strict-transport-security", "V3.4.3": "content-security-policy",
                "V3.4.4": "x-content-type-options", "V3.4.6": "content-security-policy"}[requirement]
        # Preserve legacy missing-header findings; add precise candidates for
        # present-but-inadequate policies and the stricter CSP framing clause.
        if name in missing or requirement == "V3.4.6" and "x-frame-options" in missing:
            continue
        findings.append(FindingSpec(
            check_id="headers.security", detail=f"policy:{requirement}",
            title=f"Response policy does not meet ASVS {requirement} minima",
            severity="medium" if requirement in ("V3.4.1", "V3.4.3") else "low",
            confidence="high", description=item["reason"], url=resp.url,
            evidence=[Evidence("proof", resp.exchange_id, excerpt(headers_line),
                               "Observed response headers; not application-wide coverage")],
            verify={"url": resp.url, "header": name, "expect": requirement},
            observation_key=f"headers.security|{url}"))

    obs = Observation(
        key=f"headers.security|{url}",
        label=f"{len(missing)} security headers missing on {url}"
        if missing else f"security headers present on {url}",
        url=url, exchange_ids=resp.exchange_ids,
        facts={"status": resp.status, "missing": missing, "asvs": policy,
               "present": [h for h, _, _, _, _ in HEADER_CHECKS
                           if resp.header(h) is not None]})
    summary = (f"{len(missing)} missing security headers on {url}"
               if missing else f"security headers present on {url}")
    failures = sum(item["state"] == "fail" for item in policy)
    summary += f"; {failures} response-level ASVS policy gap(s), no whole-requirement pass"
    return ToolResult(summary=summary, counts={"status": resp.status,
                                               "missing": len(missing), "policy_failures": failures},
                      observations=[obs], findings=findings)


async def disclosure(ctx: ToolContext) -> ToolResult:
    """`Server` / `X-Powered-By` banners that reveal a software version."""
    url = ctx.params["url"]
    resp = await ctx.http.get(url)
    findings: list[FindingSpec] = []
    seen: list[str] = []
    for name in DISCLOSURE_HEADERS:
        value = resp.header(name)
        if not value or not VERSION_BANNER.match(value.strip()):
            continue
        seen.append(f"{name}: {value.strip()}")
        findings.append(FindingSpec(
            check_id="headers.disclosure", detail=f"version:{name}",
            title=f"{name} header reveals a software version",
            severity="low" if name == "server" else "info", confidence="high",
            description=f"The response from {url} advertises `{name}: {value.strip()}`, "
                        "which identifies the software and its version and helps an "
                        "attacker match known vulnerabilities.",
            url=url, method="GET",
            evidence=[Evidence(role="proof", exchange_id=resp.exchange_id,
                               excerpt=excerpt(header_excerpt(resp.headers, (name,))),
                               note="banner header")],
            verify={"url": url, "header": name, "value": value.strip()},
            cwe="CWE-200",
            references=[{"title": "Server header (MDN)", "url": MDN_SERVER}],
            detection_hints=[{
                "type": "waf_rule",
                "title": "Strip version banners at the edge",
                "content": f"Remove or generalise the {name} header on every response.",
            }],
            observation_key=f"headers.disclosure|{url}|{name}"))
    obs = Observation(key=f"headers.disclosure|{url}",
                      label=f"version banners: {'; '.join(seen)}" if seen
                      else f"no version banners on {url}",
                      url=url, exchange_ids=resp.exchange_ids,
                      facts={"status": resp.status, "banners": seen})
    return ToolResult(
        summary=f"{len(seen)} version banner(s) on {url}" if seen
        else f"no version banners on {url}",
        counts={"status": resp.status, "banners": len(seen)},
        observations=[obs], findings=findings)
