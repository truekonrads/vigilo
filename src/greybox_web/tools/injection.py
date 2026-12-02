"""Injection and redirect checks: reflected canary, error-based
indicators, open redirect.

Payloads are inert (design "safety properties of payloads"): a fixed canary
(``vgl<8hex>"'<>b``) that only an *unencoded* reflection carries verbatim, a single
quote appended to a parameter's normal value, and an
``https://vigilo-probe-<rand>.invalid/`` URL (RFC 2606: ``.invalid`` never
resolves) whose only use is to be read back from a Location header — it is never
followed. The separately reviewed query-policy instrument sends only fixed
conjunctive expressions to a declared synthetic SQLite numeric lookup; it never
accepts policy SQL, broadens a result set or calls out of band. All I/O goes
through ``ctx.http``.
"""
from __future__ import annotations

import html
import json
import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from src.greybox_web.netguard import REDIRECT_CODES, HttpResponse
from src.greybox_web.tools import (
    Evidence,
    FindingSpec,
    Observation,
    ToolContext,
    ToolResult,
    excerpt,
)
from src.greybox_web.tools.discovery import ERROR_SIGNATURES

WSTG_XSS = "https://wstg.owasp.org/latest/11-Injection/01-Reflected_Cross_Site_Scripting"
WSTG_SQL = "https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection"
WSTG_ERRORS = ("https://wstg.owasp.org/latest/12-Error_Handling/"
               "01-Improper_Error_Handling")
WSTG_REDIRECT = "https://wstg.owasp.org/latest/11-Injection/23-Server-side_URL_Redirect"


# ------------------------------------------------------------- inert payloads

def canary(token: str) -> str:
    """The reflection canary: a random marker plus the characters an unencoded
    reflection would carry (``vgl<8hex>"'<>``); the trailing ``b`` makes
    the HTML context visible."""
    return f"vgl{token}\"'<>b"


def probe_host(token: str) -> str:
    """A random host under ``.invalid`` (RFC 2606: guaranteed not to resolve)."""
    return f"vigilo-probe-{token}.invalid"


def with_query_param(url: str, name: str, value: str) -> str:
    """``url`` with query parameter ``name`` SET to ``value``; other parameters and
    their order are preserved."""
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if k != name]
    pairs.append((name, value))
    return urlunsplit(parts._replace(query=urlencode(pairs)))


def baseline_value(url: str, param: str, location: str) -> str:
    """The parameter's current value (query location), or ``test``: what a normal
    request carries, and the base the single quote is appended to."""
    if location != "form":
        for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if k == param and v:
                return v
    return "test"


async def send_value(ctx: ToolContext, url: str, param: str, location: str,
                     value: str, *, follow: bool = True) -> HttpResponse:
    """One request carrying ``value`` in ``param``: GET (query) or the form-encoded
    POST a discovered form declared. Scope and transport failures propagate (the
    supervisor records them and retries or fails the work order)."""
    if location == "form":
        return await ctx.http.post(url, {param: value})
    return await ctx.http.get(with_query_param(url, param, value), follow=follow)


# ------------------------------------------------------------- detection

def reflected_unencoded(resp: HttpResponse, mark: str) -> bool:
    """The exact canary — including its raw ``< > " '`` characters — appears in an
    HTML response (status < 500: a 5xx body echo is noise, not a reflection)."""
    return resp.is_html and resp.status < 500 and mark in resp.text


# Conservative database-error text. Never bare "select from" prose.
SQL_SIGNATURES = (
    re.compile(r"(?i)you have an error in your sql syntax"),
    re.compile(r"(?i)sql syntax"),
    re.compile(r"(?i)sqlstate\["),
    re.compile(r"(?i)ora-\d{5}"),
    re.compile(r"(?i)psycopg2\."),
    re.compile(r"(?i)sqlite3?\."),
    re.compile(r"(?i)mysql_fetch"),
    re.compile(r"(?i)warning: mysql_"),
    re.compile(r"(?i)postgres.*error"),
    re.compile(r"(?i)unterminated quoted string"),
    re.compile(r"(?i)odbc driver"),
    re.compile(r"(?i)microsoft ole db"),
    re.compile(r"(?i)sql server error"),
    re.compile(r"(?i)jdbc \w*exception"),
    re.compile(r"(?i)doctrine\\dbal"),
)


def error_indicator(probe: str, baseline: str) -> tuple[str | None, bool]:
    """The first signature the single-quote probe *newly* triggers: present in the
    probe response and absent from the baseline (the comparison is the indicator).
    Returns ``(matched text, is_sql)``, or ``(None, False)`` when clean."""
    for rx in SQL_SIGNATURES:
        m = rx.search(probe or "")
        if m and not rx.search(baseline or ""):
            return m.group(0)[:120], True
    for rx in ERROR_SIGNATURES:
        m = rx.search(probe or "")
        if m and not rx.search(baseline or ""):
            return m.group(0)[:120], False
    return None, False


# ------------------------------------------------------------- checks

SIEM_QUERY = ('web.accesslog where to_lower(url) like "%vgl%" '
              'or to_lower(url) like "%vigilo-probe%" | count by host, path')


def _hints(check: str, log_signature: str, hardening: str) -> list[dict[str, str]]:
    return [
        {"type": "log_signature", "title": f"Probe values of {check}",
         "content": log_signature},
        {"type": "siem_query", "title": "Vigilo probe traffic",
         "content": SIEM_QUERY},
        {"type": "waf_rule", "title": "Blunt the probe at the edge",
         "content": hardening},
    ]


REFLECTION_LOG = ("GET/POST lines whose query or form parameter carries a value "
                  "like vgl<hex>\"'<>b are this Vigilo canary (injection."
                  "reflection), not an attack.")
REFLECTION_WAF = ("Encode untrusted values by output context (element body, "
                  "attribute, JavaScript, URL); a reflection that still carries "
                  "raw <, >, \" or ' characters needs context and execution verification.")
ERRORS_LOG = ("Requests whose parameter value is a normal value with a single "
              "quote appended (e.g. id=1%27) are this Vigilo check (injection."
              "errors), not an attack.")
ERRORS_WAF = ("Use parameterised queries everywhere and answer failures with a "
              "generic error page — no SQL text, stack traces or framework "
              "banners.")
REDIRECT_LOG = ("Requests whose redirect parameter carries an https://vigilo-"
                "probe-<hex>.invalid/ value are this Vigilo check (redirect.open); "
                "the host never resolves and is never contacted.")
REDIRECT_WAF = ("Resolve redirect targets server-side against an allow-list of "
                "paths and hosts; never pass a user-controlled value straight into "
                "a Location header.")


async def reflection(ctx: ToolContext) -> ToolResult:
    """An inert canary reflected unencoded into an HTML response (potential XSS)."""
    url = ctx.params["url"]
    param = ctx.params["param"]
    location = ctx.params.get("location") or "query"
    mark = canary(ctx.token())                 # one canary per run of the tool
    resp = await send_value(ctx, url, param, location, mark)
    method = "POST" if location == "form" else "GET"
    reflected = reflected_unencoded(resp, mark)
    path = urlsplit(url).path or "/"
    findings: list[FindingSpec] = []
    if reflected:
        findings.append(FindingSpec(
            check_id="injection.reflection", detail=f"{param}@{location}",
            title=f"Unencoded reflection of parameter {param} (potential XSS)",
            severity="medium", confidence="high",
            description=f"The value of {param} (sent in the {location}) is echoed "
                        f"into the HTML of {url} without encoding: the inert canary "
                        f"Vigilo sent, including its raw <, >, \" and ' characters, "
                        f"appears verbatim in the response. This is an indicator; "
                        f"context and browser execution remain unverified.",
            url=url, method=method, parameter=param, param_location=location,
            asset_url=url,
            evidence=[Evidence(role="proof", exchange_id=resp.exchange_id,
                               excerpt=excerpt(resp.text, mark),
                               note="unencoded canary reflection")],
            verify={"url": url, "param": param, "location": location},
            cwe="CWE-79",
            references=[{"title": "OWASP WSTG — reflected cross-site scripting",
                         "url": WSTG_XSS}],
            detection_hints=_hints("injection.reflection", REFLECTION_LOG,
                                   REFLECTION_WAF),
            observation_key=f"injection.reflection|{url}|{location}:{param}"))
    obs = Observation(
        key=f"injection.reflection|{url}|{location}:{param}",
        label=f"{param} on {path} reflects input unencoded" if reflected
        else f"no unencoded reflection of {param} on {path}",
        url=url, exchange_ids=resp.exchange_ids,
        facts={"param": param, "location": location, "reflected": reflected,
               "status": resp.status, "method": method})
    return ToolResult(
        summary=f"canary in {param}: "
                f"{'reflected unencoded' if reflected else 'not reflected'}",
        counts={"probed": 1, "reflected": 1 if reflected else 0},
        observations=[obs], findings=findings)


async def errors(ctx: ToolContext) -> ToolResult:
    """A single quote that triggers an SQL or stack-trace error the baseline does
    not carry (error-based injection indicator)."""
    url = ctx.params["url"]
    param = ctx.params["param"]
    location = ctx.params.get("location") or "query"
    base_value = baseline_value(url, param, location)
    probe_value = base_value + "'"
    base = await send_value(ctx, url, param, location, base_value)
    probe = await send_value(ctx, url, param, location, probe_value)
    method = "POST" if location == "form" else "GET"
    signature, sql = error_indicator(probe.text, base.text)
    findings: list[FindingSpec] = []
    if signature:
        findings.append(FindingSpec(
            check_id="injection.errors", detail=f"{param}@{location}",
            title=f"Error-based injection indicator on {param}",
            severity="high" if sql else "medium", confidence="high",
            description=f"Appending a single quote to the {location} parameter "
                        f"{param} makes {url} answer with a database error the "
                        f"normal request does not carry (matched: {signature!r}). "
                        f"The value likely reaches a SQL interpreter or an "
                        f"unhandled exception path.",
            url=url, method=method, parameter=param, param_location=location,
            asset_url=url,
            evidence=[Evidence(role="proof", exchange_id=probe.exchange_id,
                               excerpt=excerpt(probe.text, signature),
                               note="error signature present on the probe only")],
            verify={"url": url, "param": param, "location": location,
                    "value": probe_value},
            cwe="CWE-209",
            references=[{"title": "OWASP WSTG — SQL injection", "url": WSTG_SQL},
                        {"title": "OWASP WSTG — improper error handling",
                         "url": WSTG_ERRORS}],
            detection_hints=_hints("injection.errors", ERRORS_LOG, ERRORS_WAF),
            observation_key=f"injection.errors|{url}|{location}:{param}"))
    obs = Observation(
        key=f"injection.errors|{url}|{location}:{param}",
        label=f"{param} triggers an error the baseline does not carry" if signature
        else f"no error-based indicator on {param}",
        url=url, exchange_ids=base.exchange_ids + probe.exchange_ids,
        facts={"param": param, "location": location, "signature": signature,
               "baseline_status": base.status, "probe_status": probe.status,
               "indicator": signature is not None})
    return ToolResult(
        summary=f"single quote in {param}: "
                + (f"error signature {signature!r}" if signature
                   else "no indicator"),
        counts={"probed": 2, "indicator": 1 if signature else 0},
        observations=[obs], findings=findings)


async def open_redirect(ctx: ToolContext) -> ToolResult:
    """A redirect parameter that sends the user to an arbitrary host (the probe
    host is read back from Location, never followed)."""
    url = ctx.params["url"]
    param = ctx.params["param"]
    location = ctx.params.get("location") or "query"
    host = probe_host(ctx.token())
    resp = await send_value(ctx, url, param, location, f"https://{host}/",
                            follow=False)      # the target host is never requested
    method = "POST" if location == "form" else "GET"
    header = resp.header("location")
    target = (urlsplit(urljoin(resp.url, header)).hostname or "") if header else ""
    open_ = resp.status in REDIRECT_CODES and target == host
    findings: list[FindingSpec] = []
    if open_:
        findings.append(FindingSpec(
            check_id="redirect.open", detail=f"{param}@{location}",
            title=f"Open redirect through {param}",
            severity="medium", confidence="high",
            description=f"The {location} parameter {param} of {url} is used as the "
                        f"redirect target: the endpoint answered {resp.status} with "
                        f"a Location pointing at the host Vigilo chose ({host}, "
                        f"reserved .invalid, never contacted). An attacker can send "
                        f"users to any host through this endpoint, e.g. in phishing "
                        f"links that keep the trusted domain.",
            url=url, method=method, parameter=param, param_location=location,
            asset_url=url,
            evidence=[Evidence(role="proof", exchange_id=resp.exchange_id,
                               excerpt=excerpt(f"Location: {header}", header),
                               note="redirect target is the probe host")],
            verify={"url": url, "param": param, "location": location},
            cwe="CWE-601",
            references=[{"title": "OWASP WSTG — server-side URL redirect",
                         "url": WSTG_REDIRECT}],
            detection_hints=_hints("redirect.open", REDIRECT_LOG, REDIRECT_WAF),
            observation_key=f"redirect.open|{url}|{location}:{param}"))
    obs = Observation(
        key=f"redirect.open|{url}|{location}:{param}",
        label=f"{param} redirects to an arbitrary host" if open_
        else f"{param} does not redirect to an arbitrary host",
        url=url, exchange_ids=resp.exchange_ids,
        facts={"param": param, "location": location, "status": resp.status,
               "location_header": target or None, "open": open_})
    return ToolResult(
        summary=f"redirect target in {param}: "
                + (f"arbitrary host accepted ({resp.status})" if open_
                   else "not arbitrary"),
        counts={"probed": 1, "open": 1 if open_ else 0},
        observations=[obs], findings=findings)


class _EncodingSlot(HTMLParser):
    """Locate one declared HTML slot without executing or normalizing its bytes."""

    def __init__(self, source, sink_id):
        super().__init__(convert_charrefs=False)
        self.sink_id, self.slots = sink_id, []
        self.line_starts = [0, *(m.end() for m in re.finditer('\n', source))]
        self.feed(source)
        self.close()

    def _offset(self):
        line, column = self.getpos()
        return self.line_starts[line - 1] + column

    def handle_starttag(self, tag, attrs):
        if ('id', self.sink_id) in attrs:
            raw = self.get_starttag_text()
            self.slots.append(dict(tag=tag, raw=raw, start=self._offset() + len(raw), end=None))

    def handle_endtag(self, tag):
        for slot in reversed(self.slots):
            if slot['tag'] == tag and slot['end'] is None:
                slot['end'] = self._offset()
                break


def _encoding_outcome(response, case, value):
    if response.status != 200 or not response.is_html or response.truncated or len(response.body) > 65536:
        return 'context_unresolved'
    text = response.text
    slots = _EncodingSlot(text, case['sink_id']).slots
    if len(slots) != 1:
        return 'context_unresolved'
    slot = slots[0]
    context = case['context']
    if context in ('html_attribute', 'url'):
        attribute = re.search(r'\s' + re.escape(case['attribute']) + r'\s*=\s*([\"\'])(.*?)\1',
                              slot['raw'], re.S | re.I)
        if attribute is None:
            return 'context_unresolved'
        raw = attribute.group(2)
        observed = (html.unescape(raw) == value and '<' not in raw if context == 'html_attribute'
                    else quote(value, safe='') in html.unescape(raw))
    else:
        if slot['end'] is None or (context == 'javascript') != (slot['tag'] == 'script'):
            return 'context_unresolved'
        raw = text[slot['start']:slot['end']]
        if context == 'html_text':
            if slot['tag'] in ('style', 'textarea', 'title'):
                return 'context_unresolved'
            observed = html.unescape(raw) == value and '<' not in raw
        else:
            encoded = json.dumps(value)
            for char in "<>&'":
                encoded = encoded.replace(char, f'\\u{ord(char):04x}')
            observed = encoded in raw
    if observed:
        return 'encoding_observed'
    region = (text[slot['start'] - len(slot['raw']):slot['start'] + len(value)]
              if context in ('html_attribute', 'url') else raw)
    if any(c in value for c in '<>\"\'&\\') and value in region:
        return 'unencoded_indicator'
    return 'changed_literal_or_unsupported_encoding'


async def contextual_encoding(ctx: ToolContext) -> ToolResult:
    """Three inert GET inputs per reviewed case; no script execution or verdict."""
    from src.greybox_web.netguard import (
        BudgetExhausted, RunCancelled, ScopeViolation, TransportFailure,
    )
    method = 'injection.policy'
    policy = ctx.owner_policy
    observations = []
    if (ctx.owner_policy_error or not isinstance(policy, dict)
            or set(policy) != {'schema', 'method', 'cases'}
            or policy.get('schema') != 'vigilo.asvs.verification/1' or policy.get('method') != method
            or not isinstance(policy.get('cases'), list) or not 1 <= len(policy['cases']) <= 8):
        return ToolResult(summary='Context encoding blocked: accepted bounded policy unavailable',
            observations=[Observation(method, 'Encoding policy gap', facts={'state': 'blocked', 'coverage': 'partial'})])
    sessions = {'anon', *(str(s['label']) for s in ctx.http.sessions())}
    for index, case in enumerate(policy['cases']):
        facts = dict(state='inconclusive', coverage='partial', execution_proven=False, probes=[])
        stopped = False
        try:
            if not isinstance(case, dict):
                raise ValueError('case must be an object')
            kind = case.get('context')
            extra = {'attribute'} if kind in ('html_attribute', 'url') else set()
            if (kind not in ('html_text', 'html_attribute', 'url', 'javascript')
                    or set(case) != {'id', 'url', 'parameter', 'session', 'context', 'sink_id'} | extra):
                raise ValueError('unsupported context or case fields')
            if not all(isinstance(case[k], str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}', case[k])
                       for k in ('id', 'parameter', 'session', 'sink_id')):
                raise ValueError('invalid bounded labels')
            if case['session'] not in sessions or not ctx.scope.allow_auth_testing:
                raise ValueError('identity or policy testing not authorized')
            if extra and case['attribute'] not in (
                    ('value', 'title', 'data-value') if kind == 'html_attribute' else ('href', 'src', 'action')):
                raise ValueError('unsupported attribute')
            if not isinstance(case['url'], str) or not 1 <= len(case['url']) <= 1000:
                raise ValueError('bounded URL required')
            url = urljoin(ctx.base_url, case['url'])
            parsed = urlsplit(url)
            if (parsed.username or parsed.password or parsed.fragment or parsed.query
                    or any(c in url for c in '\r\n\t') or not ctx.scope.check_url(url).allowed):
                raise ValueError('URL is not an authorized query-free endpoint')
            facts.update(case_id=case['id'], context=kind, identity=case['session'])
            marker = canary(ctx.token()) + '&\\'
            for probe_kind, value in [('literal_control', f'vgl{ctx.token()}%3Cliteral%3E'),
                                      ('metacharacters', marker), ('encoded_literal', quote(marker, safe=''))]:
                response = await ctx.http.request('GET', with_query_param(url, case['parameter'], value),
                    session=case['session'], follow=False)
                facts['probes'].append(dict(kind=probe_kind, outcome=_encoding_outcome(response, case, value),
                                             exchange_ids=response.exchange_ids))
        except (ValueError, ScopeViolation, TransportFailure, BudgetExhausted, RunCancelled) as exc:
            facts.update(state='blocked', gap=type(exc).__name__)
            stopped = isinstance(exc, (BudgetExhausted, RunCancelled))
        observations.append(Observation(f'{method}|case-{index}', 'Scoped context encoding observations', facts=facts,
            exchange_ids=[exchange for probe in facts['probes'] for exchange in probe['exchange_ids']]))
        if stopped:
            break
    return ToolResult(summary=f'{method}: {len(observations)} cases; reflection is not execution or an ASVS pass',
                      observations=observations, counts={'cases': len(observations),
                          'unattempted_cases': len(policy['cases']) - len(observations)})


def _query_result(response, case):
    """Closed synthetic-record oracle. Never retain response data in facts."""
    if (response.status != 200 or response.truncated or len(response.body) > 4096
            or response.content_type.split(';')[0].strip() != 'application/json'):
        return 'unresolved'
    try:
        # Duplicate keys are ambiguous, not an independently observed predicate.
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate key')
                result[key] = value
            return result
        data = json.loads(response.text, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return 'unresolved'
    if data == {'records': []}:
        return 'absent'
    expected = {'records': [{'id': case['record_id'], 'marker': case['marker']}]}
    # bool is not a numeric record identity, despite Python equality rules.
    if data == expected and type(data['records'][0]['id']) is int:
        return 'present'
    return 'unresolved'


async def bounded_query(ctx: ToolContext) -> ToolResult:
    """Reviewed SQLite numeric lookup only; six fixed conjunctive GET controls.

    The owner inventory must identify a read-only synthetic lookup whose entire
    predicate is a numeric ID equality (no surrounding OR, login or authorization
    query). This is reviewed provenance, not source tracing. No policy SQL is
    accepted. The JSON wire oracle contains only that synthetic ID and marker.
    Absence of interpretation is NOT proof of parameterization or ASVS safety.
    """
    from src.greybox_web.netguard import (
        BudgetExhausted, RunCancelled, ScopeViolation, TransportFailure,
    )
    method = 'injection.query_policy'
    policy = ctx.owner_policy
    if (ctx.owner_policy_error or not isinstance(policy, dict)
            or set(policy) != {'schema', 'method', 'cases'}
            or policy.get('schema') != 'vigilo.asvs.verification/1'
            or policy.get('method') != method or not isinstance(policy.get('cases'), list)
            or not 1 <= len(policy['cases']) <= 8):
        return ToolResult(summary='Query verification blocked: accepted bounded policy unavailable',
            observations=[Observation(method, 'Query policy gap',
                facts={'state': 'blocked', 'coverage': 'partial', 'gap': 'accepted_policy_unavailable'})])
    observations = []
    sessions = {'anon', *(str(s['label']) for s in ctx.http.sessions())}
    for index, case in enumerate(policy['cases']):
        facts = dict(state='inconclusive', coverage='partial', probes=[],
                     interpretation_observed=False, source_correspondence='missing',
                     gaps=['other_engines_untested', 'whole_requirement_not_assessed'])
        url = None
        stopped = False
        try:
            if not isinstance(case, dict) or set(case) != {
                    'id', 'url', 'parameter', 'session', 'engine', 'record_id', 'marker', 'inventory'}:
                raise ValueError('invalid_case')
            for key in ('id', 'parameter', 'session', 'marker'):
                if not isinstance(case[key], str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}', case[key]):
                    raise ValueError('invalid_label')
            facts.update(case_id=case['id'], engine=case['engine'], identity=case['session'])
            if case['engine'] != 'sqlite':
                raise ValueError('engine_untested')
            if type(case['record_id']) is not int or not 1 <= case['record_id'] <= 2147483647:
                raise ValueError('invalid_synthetic_record')
            inventory = case['inventory']
            if (not isinstance(inventory, dict) or set(inventory) != {
                    'input_ref', 'boundary', 'build_id', 'query_shape', 'purpose', 'source'}
                    or inventory['query_shape'] != 'single_numeric_id_equality'
                    or inventory['purpose'] != 'read_only_synthetic_lookup'):
                raise ValueError('inventory_contract_required')
            for key in ('input_ref', 'boundary', 'build_id'):
                if not isinstance(inventory[key], str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}', inventory[key]):
                    raise ValueError('invalid_inventory_reference')
            facts.update(inventory_ref=inventory['input_ref'], boundary=inventory['boundary'],
                         build_id=inventory['build_id'])
            source = inventory['source']
            if source is not None:
                if (not isinstance(source, dict) or set(source) != {'file', 'line', 'sink', 'build_id'}
                        or type(source['line']) is not int or not 1 <= source['line'] <= 1000000
                        or any(not isinstance(source[k], str) or not 1 <= len(source[k]) <= 200
                               for k in ('file', 'sink', 'build_id'))):
                    raise ValueError('invalid_source_reference')
                facts['source_correspondence'] = ('owner_reviewed_same_build'
                    if source['build_id'] == inventory['build_id'] != 'unknown' else 'unresolved_build')
            if facts['source_correspondence'] != 'owner_reviewed_same_build':
                facts['gaps'].append('source_correspondence_missing_or_unresolved')
            else:
                facts['gaps'].append('source_correspondence_not_independently_traced')
            if case['session'] not in sessions or not ctx.scope.allow_auth_testing:
                raise ValueError('identity_testing_not_authorized')
            if not isinstance(case['url'], str) or not 1 <= len(case['url']) <= 1000:
                raise ValueError('invalid_url')
            url = urljoin(ctx.base_url, case['url'])
            parsed = urlsplit(url)
            if (parsed.username or parsed.password or parsed.fragment or parsed.query
                    or any(c in url for c in '\r\n\t') or not ctx.scope.check_url(url).allowed):
                raise ValueError('scope_denied')
            number = str(case['record_id'])
            probes = [('baseline', number), ('numeric_canonicalization', '000' + number),
                      ('conjunctive_true', number + ' AND 1=1'),
                      ('conjunctive_false', number + ' AND 1=0'),
                      ('encoded_literal', quote(number + ' AND 1=1', safe='')),
                      ('baseline_repeat', number)]
            for kind, value in probes:
                response = await ctx.http.request('GET', with_query_param(url, case['parameter'], value),
                                                  session=case['session'], follow=False)
                outcome = _query_result(response, case)
                facts['probes'].append(dict(kind=kind, outcome=outcome, exchange_ids=response.exchange_ids))
                if outcome == 'unresolved' or (kind in ('baseline', 'baseline_repeat') and outcome != 'present'):
                    facts['gaps'].append('synthetic_resource_or_response_unresolved')
                    break
            outcomes = [probe['outcome'] for probe in facts['probes']]
            if outcomes == ['present', 'present', 'present', 'absent', 'absent', 'present']:
                facts.update(outcome='bounded_query_interpretation_observed', interpretation_observed=True)
            elif outcomes == ['present', 'present', 'absent', 'absent', 'absent', 'present']:
                facts.update(outcome='no_interpretation_observed')
                facts['gaps'].append('parameterization_not_proven')
            else:
                facts.update(outcome='query_boundary_unresolved')
                facts['gaps'].append('canonicalization_or_predicate_unresolved')
        except (ValueError, ScopeViolation, TransportFailure, BudgetExhausted, RunCancelled) as exc:
            facts.update(state='blocked', gap=str(exc) if isinstance(exc, ValueError) else type(exc).__name__)
            stopped = isinstance(exc, (BudgetExhausted, RunCancelled))
        observations.append(Observation(f'{method}|case-{index}', 'Scoped synthetic query observations',
            facts=facts, url=url, exchange_ids=[exchange for probe in facts['probes']
                                               for exchange in probe['exchange_ids']]))
        if stopped:
            break
    return ToolResult(summary=f'{method}: bounded observations only; no ASVS pass or parameterization proof',
        observations=observations, counts={'cases': len(observations),
            'unattempted_cases': len(policy['cases']) - len(observations)})
