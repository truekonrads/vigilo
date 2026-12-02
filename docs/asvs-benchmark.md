# ASVS fixture-linked benchmark (initial release)

This benchmark measures **bounded fixture/tool correctness**, separately from
**autonomous model quality**. It is not ASVS compliance, certification, complete
L2 coverage, or evidence for a whole-requirement pass. Scan completion is not an
ASVS determination. Eight of the 253 cumulative L2 requirements have linked
subcases, plus one additional L3 cookie-size requirement (V3.3.5). All nine have
substantial untested clauses/surfaces. There are 23
deterministic subcases: eleven scoped violations, eleven negative controls and one
indicator-only case.

## Reproduce without models or platform writes

From a provisioned checkout with the web API/test dependencies installed:

```sh
.venv/bin/python -m pytest -q tests/test_asvs_benchmark.py tests/test_asvs_catalogue.py tests/greybox_web/test_tools_pentest.py
.venv/bin/python scripts/asvs_benchmark.py --out .amp/in/orb-backup/asvs-benchmark-local
```

Use a **new output directory** each time; existing output is never overwritten.
The second command starts/stops the existing synthetic `target_app` and
`harbor_docs` fixtures on ephemeral loopback ports, invokes real registered tools
through the guarded HTTP client, and writes `benchmark.json`. It needs no API,
database, model credentials, Docker, production access, or model calls. Two fixture
accounts are logged in with their existing synthetic passwords; these are not
production credentials. Exceptions, missing sessions and tool skips are unresolved,
not successful negative tests. A nonzero exit means a mismatch, missing work, or an
overclaim; the JSON retains the reason/status. Setup failures before a fixture is
available may instead fail the command directly; they do not produce success.

## Independent expectations and exact scope

The evaluator-only `CASES` in `scripts/asvs_benchmark.py` states expected behavior
from the fixture handlers, independently of the detector and catalogue mappings.
Changing a detector must not silently change this oracle. Review oracle edits
against the actual fixture and the complete pinned requirement text.

| Requirement | Method | Fixture subcases and independent expectation |
|---|---|---|
| V3.4.4 | `headers.security` | `target_app` GET `/` lacks X-Content-Type-Options (**vulnerable** scoped response); `harbor_docs` GET `/login` sends `nosniff` (**secure** negative control). |
| V3.4.4 | `headers.security` | `/policy/nosniff-wrong` sends `sniff` (**vulnerable**); `/policy/nosniff-combined` sends `nosniff` first, then `bad` (**secure** for Fetch's first-value behavior). |
| V3.4.3 | `headers.security` | `/policy/csp-report-only` does not enforce (**vulnerable**); `/policy/csp-permissive` allows arbitrary scripts (**vulnerable**); `/policy/csp-split` jointly constrains objects/base/scripts with two enforcing fields (**secure** syntactic minimum, not source-trust proof). |
| V3.4.6 | `headers.security` | `/policy/frame-xfo` supplies XFO but no mandatory CSP framing directive (**vulnerable** ASVS subcase, not a demonstrated clickjacking exploit); `/policy/frame-csp` supplies enforcing `frame-ancestors 'none'` (**secure** scoped control). |
| V3.3.2 | `cookies.flags` | `/policy/cookie-samesite-bad` sends invalid `SameSite=bad` (**vulnerable** syntax); `/policy/cookie-samesite-good` sends `SameSite=None; Secure` (**secure** syntax; purpose remains unknown). |
| V3.3.5 | `cookies.flags` | `/policy/cookie-oversize` name/value is 4097 bytes (**vulnerable**); `/policy/cookie-size-limit` is exactly 4096 bytes (**secure** scoped control). |
| V8.2.2 | `authz.object` | `target_app` note 1 belongs to alice but anonymous/bob can read it (**vulnerable**); note 3 belongs to bob, who can read it while alice/anonymous are refused (**secure**). |
| V8.2.2 | `authz.policy` | `/policy/authorization/open` exposes alice's alpha-tenant record to bob (**vulnerable**); `/policy/authorization/private` refuses bob while alice can read it (**secure**). |
| V8.2.3 | `authz.policy` | `/policy/authorization/field-open` exposes alice's protected top-level field to bob (**vulnerable**); `/policy/authorization/field-private` omits it for bob while alice sees it (**secure**). |
| V1.2.1 | `injection.reflection` | `target_app` `/search?q=hello` renders q unescaped in HTML (**vulnerable encoding**); `/safe-search?q=hello` escapes q (**secure**). No browser script execution is claimed. |
| V1.2.4 | `injection.errors` | `target_app` `/item?id=1` emits canned SQL error text for a quote (**indicator-only**); `/safe-search?q=hello` has no SQL error signature (**secure** negative control for the detector only). No real database is queried. |

“Secure” is a fixture subcase label, not a requirement verdict. Repeated reflection
or error reproduction does not prove XSS execution or SQL exploitation. A missing
header is a response-level violation, not proof of an exploit. Known owner/permission
expectations make the authorization fixture meaningful; shared access alone in an
unknown application would not prove a violation. Read-only object access says
nothing about write/delete/field-level permissions. Header presence or a correct value does not prove
correct values on every response. The input probes do not establish query
parameterization, every encoding context, or coverage of all application input.

The catalogue now includes 35 explicitly **partial** evidence-method associations,
including bounded owner-policy authorization. Input-probe links in this benchmark
still have `unsupported` catalogue mappings. Neither a partial association nor a
correct fixture result is a supported whole-requirement verifier.

The four policy-authorization cases use evaluator-only synthetic owner expectations;
they are not uploaded or inferred during autonomous mode. Browser, session,
authentication, token and federation experiments have additional secure/vulnerable
fixture tests in `tests/greybox_web/test_*policy.py`, with native-browser transport
controls in `test_browser_transport.py`. They are separate from these 23 scored
benchmark rows. Run browser tests explicitly with `-o addopts=''` to include slow
Chromium checks. Do not combine overlapping test counts into a coverage percentage.

The response-policy subcases inspect the tool's structured requirement-labelled
observations, not unrelated findings at the same endpoint. Missing observations
are blocked work, not successful negative controls. Successful local syntactic
controls remain `inconclusive` as whole-requirement evidence. Independent refetch,
HTTPS HSTS boundaries, prefix case, duplicate/malformed attributes and unknown
purpose are covered additionally in `test_header_policy.py` and
`test_cookie_policy.py` using synthetic response objects. The live benchmark uses
loopback HTTP, so it does not exercise TLS, actual HSTS browser state, cookie
storage enforcement or real browser CSP effects. Those remain separate evidence.

## Optional autonomous quality evaluation — not run for this release

Only opt in after approving model cost and preparing a **disposable local development
API/worker**, including its normal provider configuration and admin credentials
(`VIGILO_FIRST_ADMIN_EMAIL` / `VIGILO_FIRST_ADMIN_PASSWORD`, following the existing
eval harness). Never point this at production or a forwarded production API.

```sh
.venv/bin/python scripts/asvs_benchmark.py --autonomous \
  --api http://127.0.0.1:8080 --backend codex --model YOUR_APPROVED_MODEL \
  --repeat 3 --max-requests 500 --max-duration 600 \
  --out .amp/in/orb-backup/asvs-model-quality-approved
```

The driver requires an explicit model and loopback API. This mode **does create**
local vault credentials, targets and runs; it may incur model costs. It reuses
`greybox_eval.Api`, `Target`, and `one_run` without changing the legacy CLI or scoring.
Each fixture/repeat gets a fresh fixture process and distinct output directory/run
identity. Fixed fixture ports 18649/18650 must be free. Agent input is only a generic
objective, base URL, normal limits and existing test accounts (target_app only).
No expected outcomes, seeded paths, requirement text, scoring rules, oracle, or
owner evidence is sent to agents. Do not upload this checkout as an agent artifact.

Model/backend, request/duration/concurrency/rate/page limits, repeat, run ID/status,
revision/dirty flag, fixture reset policy, evaluator/oracle hashes and catalogue
source/checksum/license are recorded. Compare individual repeats; do not present
a cherry-picked best run as model reliability. Legacy findings/events/report/model
files remain alongside each repeat. There is no semantic grading of arbitrary
agent prose or dynamically composed checks: the initial scorer uses exact built-in
check IDs, endpoint paths and the header name in API finding titles. It is a
conservative discovery/claim benchmark, not a complete finding evaluator.

Added structured policy-row subcases are not scored from autonomous finding
titles: those titles cannot establish which policy row was evaluated. They stay
unresolved in that mode. Present-but-invalid `nosniff` findings require the exact
ASVS requirement in the title; an unrelated header finding does not count.

Missing credentials, transport failure and aborted work produce blocked results
and a failing exit, never a pass. No matching finding is **not_tested**, not secure;
negative controls cannot earn correctness credit merely from silence. Thus the
autonomous total is deliberately not a conventional all-green success rate:
review the explicit missed/false violations, missed indicators, overclaims and
unresolved rows. Non-rejected findings count as detection signals, not exploitation
proof. A vulnerability-class finding on the canned SQL indicator is flagged for
overclaim review even if the platform says it reproduced the indicator.

Existing ASVS snapshots are read through the authenticated API, saved separately,
and audited for current/historical proposed/accepted whole passes (including stale
passes). Any such pass is unjustified by these partial fixtures. This driver never
creates assessments, submits evidence or accepts determinations. With no snapshots,
the audit explicitly says **not assessed**; an empty pass list is not proof that
ASVS review workflows or every possible prose compliance claim were tested.

## Provenance and release limits

Each JSON includes the full text and advisory mapping of linked requirements from
the shared checksum-validated ASVS 5.0.0 catalogue: OWASP release tag
`v5.0.0_release`, commit `5cf9b032440be53ce345ab3c130fda46ba1ce7a2`, CSV SHA-256
`98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680`.
Copyright © 2008–2025 The OWASP Foundation; requirement text is **CC-BY-SA-4.0**.
See [source, attribution and bundled licence](../src/asvs/README.md#source-integrity-and-licensing).
Benchmark links do not modify the standard or imply OWASP endorsement.

The P0 local deterministic result was 8/8 scoped tool expectations, with no
missed/false violations, missed indicators, exploitation overclaims or blocked
subcases. No requirement passes were emitted. This does **not** test real model
planning, live model credentials, repeated model variance, human review quality,
all 253 requirements, UI, real PostgreSQL or production. Paid/autonomous model
runs were intentionally **not run**; their repetition/oracle-isolation/error paths
are tested with mocks only. Combined pipeline/API/UI release acceptance remains
the separate integration task, not something this benchmark marks complete.

The ASVS-06 expansion produced **19/19** scoped tool expectations, with zero
missed/false violations, missed indicators, blocked cases or whole-requirement
passes. Its catalogue/header/cookie/benchmark selection passed **134 tests**.
The broader backend run was **2180 passed, 3 skipped, 296 deselected, 1 failed**:
`tests/webapi/test_concurrency.py::TestConcurrencyCap::test_runs_all_created_and_listable`
raised `InvalidRequestError` at `runsvc.py`'s `session.refresh(run)`. That unchanged
concurrent-run path passed isolated reruns; 20 isolated repetitions on the P0
baseline also passed. The intermittent failure's cause is not established and the
full-suite release gate is **not green**. No unrelated run-creation fix is included.
