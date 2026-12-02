"""Cookie-flag check: HttpOnly, Secure (https) and SameSite.

The evidence excerpt is pre-masked here (cookie value replaced) so the finding
never carries the value even before persistence redaction; the exchange row is
masked structurally by ``redaction.headers`` the same way.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from src.greybox_web.tools import (
    Evidence,
    FindingSpec,
    Observation,
    ToolContext,
    ToolResult,
    excerpt,
)

COOKIE_REF = "https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie"
# Cookie names that typically carry a session -> missing flags are worse.
SESSION_COOKIE = ("session", "sid", "sess", "auth", "token", "login", "jwt", "phpsessid")


def parse_set_cookie(line: str) -> tuple[str, list[str]]:
    """``name=value; Flag; Attr=v`` -> (name lowercased, attribute list lowercased)."""
    parts = [p.strip() for p in line.split(";")]
    name = parts[0].split("=", 1)[0].strip().lower() if "=" in parts[0] else ""
    return name, [p.lower() for p in parts[1:]]


def masked(line: str) -> str:
    """Do not echo values, including malformed attribute values or cookie pairs."""
    result = evaluate_set_cookie(line, "https://redacted.invalid")
    return f"{result['cookie'] or '(malformed cookie)'}=***; (attributes omitted)"


def evaluate_set_cookie(line: str, url: str) -> dict:
    """Value-free, single-header evidence; never a whole-requirement verdict.

    Names are case-sensitive; attribute names and SameSite tokens are not.
    Duplicate security attributes are reported, not resolved by guessing a browser
    parser. No caller-supplied purpose/sharing assertions are accepted as policy.
    ``issues`` contains stable codes reproduced by :func:`cookie_issue_present`.
    """
    parts = [part.strip() for part in line.split(";")]
    name, eq, value = parts[0].partition("=")
    valid = bool(eq and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name))
    rows = []
    issues = []

    def issue(code, flag, reason):
        issues.append({"code": code, "flag": flag, "reason": reason})

    def row(rid, state, reason):
        rows.append({"requirement_id": rid, "state": state, "reason": reason,
                     "cookie": name if valid else "", "scope": "single Set-Cookie header"})

    if not valid:
        issue("malformed-cookie", "syntax", "Cookie pair has no valid name/value syntax.")
        for i in range(1, 6):
            row(f"V3.3.{i}", "inconclusive", "Malformed cookie pair; no cookie policy inferred.")
        return {"cookie": "", "issues": issues, "asvs": rows}

    attrs = {}
    for part in parts[1:]:
        key, equals, attr_value = part.partition("=")
        key = key.strip().lower()
        attrs.setdefault(key, []).append((bool(equals), attr_value.strip()))
    relevant = ("secure", "httponly", "samesite", "path", "domain")
    duplicates = {key for key in relevant if len(attrs.get(key, [])) > 1}
    for key in sorted(duplicates):
        issue(f"duplicate-{key}", key, f"Duplicate {key} attributes; effective policy is ambiguous.")
    for key in ("secure", "httponly"):
        if any(equals for equals, _ in attrs.get(key, [])):
            issue(f"malformed-{key}", key, f"{key} is a flag, not a valued attribute.")
    for key in ("path", "domain"):
        if any(not equals or not val or (key == "path" and not val.startswith("/"))
               for equals, val in attrs.get(key, [])):
            issue(f"malformed-{key}", key, f"Malformed {key} attribute.")
    for key in ("httponly", "samesite"):
        if key not in attrs:
            issue(f"missing-{key}", key, f"No {key} attribute observed (general hardening only).")
    secure = "secure" in attrs
    host = name.startswith("__Host-")
    prefixed = host or name.startswith("__Secure-")
    reasons = []
    if not secure:
        issue("missing-secure", "secure", "Secure attribute is absent.")
        reasons.append("Secure attribute is absent")
    if not prefixed:
        issue("missing-prefix", "prefix", "Name lacks case-sensitive __Host- or __Secure- prefix.")
        reasons.append("required case-sensitive name prefix is absent")
    prefix_bad = prefixed and (not secure or urlsplit(url).scheme.lower() != "https"
                              or (host and ("domain" in attrs or
                                  attrs.get("path") != [(True, "/")])))
    if prefix_bad:
        # Duplicated Path is ambiguous, not necessarily an invalid effective path.
        definite = (not secure or urlsplit(url).scheme.lower() != "https" or
                    (host and ("domain" in attrs or "path" not in attrs or
                               all(v != (True, "/") for v in attrs["path"]))))
        if definite:
            issue("invalid-prefix", "prefix", "Reserved prefix invariants are violated (Secure, HTTPS, or Host Path=/ without Domain).")
            reasons.append("reserved prefix invariants are violated")
    row("V3.3.1", "fail" if reasons else "inconclusive",
        "; ".join(reasons) if reasons else "Observed flags/prefix only; duplicate or malformed attributes and other cookie-setting paths are not certified.")

    same = attrs.get("samesite", [])
    bad_same = any(not equals or val.lower() not in ("strict", "lax", "none")
                   for equals, val in same)
    if bad_same:
        issue("invalid-samesite", "samesite", "SameSite requires an unquoted Strict, Lax or None token.")
    none_insecure = any(equals and val.lower() == "none" for equals, val in same) and not secure
    if none_insecure:
        issue("samesite-none-insecure", "samesite", "SameSite=None requires Secure.")
    row("V3.3.2", "fail" if len(same) == 1 and (bad_same or none_insecure) else "inconclusive",
        "Invalid SameSite token or None without Secure." if len(same) == 1 and (bad_same or none_insecure)
        else "Purpose is unknown; attribute presence or value cannot establish suitability; duplicates are ambiguous.")
    row("V3.3.3", "inconclusive", "Interhost sharing design is unknown; an observed Host prefix alone does not establish compliance.")
    row("V3.3.4", "inconclusive", "Script-access intent is unknown and other value-delivery channels have not been excluded.")
    size = len(name.encode("utf-8")) + len(value.encode("utf-8"))
    if size > 4096:
        issue("oversize", "size", "Cookie name plus value exceeds 4096 bytes.")
    row("V3.3.5", "fail" if size > 4096 else "inconclusive",
        "Cookie name plus value exceeds 4096 bytes." if size > 4096
        else "Observed name plus value is within 4096 bytes; other writes are untested.")
    return {"cookie": name, "issues": issues, "asvs": rows,
            "name_value_bytes": size, "duplicate_attributes": sorted(duplicates)}


def cookie_issue_present(line: str, url: str, *, cookie: str, flag: str,
                         expect: str, mode: str = "cookie-policy") -> bool:
    """Reproduce one finding on one raw header; callers must check *all* headers.

    Match the exact cookie name and stable issue code, never a value or purpose.
    Verification params are url/cookie/flag/expect/mode; legacy missing-flag
    findings can be normalized to expect='missing-' + flag by the caller.
    """
    if mode != "cookie-policy":
        return False
    result = evaluate_set_cookie(line, url)
    return result["cookie"] == cookie and any(
        issue["code"] == expect and issue["flag"] == flag for issue in result["issues"])


def _hints() -> list[dict[str, str]]:
    return [{
        "type": "waf_rule",
        "title": "Harden Set-Cookie at the edge",
        "content": "Review cookie purpose and sharing before choosing SameSite, "
                   "HttpOnly and name prefixes; enforce Secure and valid syntax.",
    }]


async def flags(ctx: ToolContext) -> ToolResult:
    url = ctx.params["url"]
    resp = await ctx.http.get(url)
    response_url = resp.url
    findings: list[FindingSpec] = []
    problems: list[str] = []
    asvs = []
    evaluations = []
    for index, line in enumerate(resp.header_all("set-cookie")):
        evaluation = evaluate_set_cookie(line, response_url)
        name = evaluation["cookie"]
        evaluations.append({**evaluation, "header_index": index})
        asvs.extend({**row, "header_index": index} for row in evaluation["asvs"])
        session_like = any(s in name.lower() for s in SESSION_COOKIE)
        for issue in evaluation["issues"]:
            flag, code = issue["flag"], issue["code"]
            problems.append(f"{name}:{code}")
            findings.append(FindingSpec(
                check_id="cookies.flags", detail=f"{name}:{code}",
                title=f"Cookie '{name or '(malformed)'}': {code}",
                severity="medium" if session_like else "low", confidence="high",
                description=issue["reason"] + " Scoped to one observed Set-Cookie header; not a compliance verdict.",
                url=response_url, method="GET",
                evidence=[Evidence(role="proof", exchange_id=resp.exchange_id,
                                   excerpt=excerpt(masked(line)),
                                   note=f"Set-Cookie header {index}; {issue['reason']} Values omitted.")],
                verify={"url": response_url, "cookie": name, "flag": flag,
                        "expect": code, "mode": "cookie-policy"},
                cwe="CWE-1004" if flag == "httponly" else "CWE-1275",
                references=[{"title": "Set-Cookie (MDN)", "url": COOKIE_REF}],
                detection_hints=_hints(),
                observation_key=f"cookies.flags|{url}"))
    obs = Observation(key=f"cookies.flags|{url}",
                      label=f"cookie flags: {', '.join(problems)}" if problems
                      else f"no cookie syntax/hardening issues observed on {url}; policy unverified",
                      url=url, exchange_ids=resp.exchange_ids,
                      facts={"status": resp.status,
                             "cookies": [masked(l) for l in resp.header_all("set-cookie")],
                             "problems": problems, "asvs": asvs,
                             "evaluations": evaluations, "response_url": response_url,
                             "limits": "Only returned Set-Cookie headers; no purpose, sharing or alternate delivery-channel evidence."})
    return ToolResult(
        summary=f"{len(problems)} cookie flag problem(s) on {url}" if problems
        else f"no cookie syntax/hardening issues observed on {url}; policy unverified",
        counts={"status": resp.status, "cookies": len(resp.header_all("set-cookie")),
                "problems": len(problems)},
        observations=[obs], findings=findings)
