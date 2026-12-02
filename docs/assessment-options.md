# Assessment options and checks

Vigilo has two complementary pipelines. **Grey-box** investigates a running web/API
target, isolated network, or uploaded artifact without needing its source. **White-box**
starts from a repository and can use a running target to prove findings and verify
patches.

This page explains the operator controls and what they change. The server remains the
authority for scope, credentials, rate limits and activity permissions; an agent or
analyst message cannot override them.

## Grey-box configuration

### Assessment type

| Type | What the agent can assess | Required boundary |
|---|---|---|
| **Web application / API** | HTTP, JavaScript UI, REST, GraphQL/JSON-RPC hints, sessions, resources and workflows | Base URL plus explicit hosts, schemes, ports and paths |
| **Network segment** | Hosts, open TCP services, banners, DNS, HTTP and TLS/security posture | Explicit IPs, CIDRs or names plus ports and protocols |
| **Artifact** | Repository tree, manifests, configuration and synthetic secret evidence offline | Uploaded snapshot through the artifact API |

Artifact mode is currently API-backed rather than exposed in the normal web-target
selector.

### Scope and network controls

- **Allowed hosts, schemes and ports** define where requests may go. Wildcards are
  limited to subdomain suffixes; a bare `*` is rejected.
- **Path prefixes** narrow the application area and **excluded paths** always win.
  Exclude destructive or operational routes such as `/logout` or `/admin/reset`.
- **Redirect policy** follows at most five in-scope hops or follows none. A redirect
  never expands the authorised boundary.
- **Network targets and ports** accept explicit addresses, CIDRs, hostnames and ranges.
  Network scope is capped and revalidated by the server.
- **Protocols** select TCP connect/banner, DNS for listed names and HTTP on listed
  address/port combinations.
- **Forward proxy** is optional. Its own host allowlist is checked in addition to the
  assessment scope.
- **Limits** cap requests, duration, concurrency, request rate, timeout and pages.
  Every browser navigation, HTTP exchange and network action is also recorded.

Private-address access is a deployment-level policy. Enabling it does not remove the
per-assessment host and port boundary.

### Authentication and identities

- **Session-cookie credential** supplies an existing low-privilege test session to
  in-scope requests. Cookie values are encrypted and redacted from model context,
  evidence and logs.
- **Test accounts** let the agent log in normally. Passwords remain in the credential
  vault and login traffic is identity-attributed. Configure the login URL with the
  account so the agent does not have to infer it.
- Two or more distinct identities enable meaningful ownership, tenant and role
  comparisons. Anonymous access is also treated as an identity.
- **Allow authentication testing** permits active login-oriented checks, including
  the bounded default-credential check. It is separate from providing a valid test
  session.

Use synthetic identities with documented ownership, membership and role differences.
A successful login alone is not an access-control vulnerability.

### Controlled state-changing tests

**Allow controlled state-changing tests** is deliberately off by default. When
selected it grants `scope.activity.state_changing=true` for that target.

The permission lets the agent exercise discovered create, update, approval, sharing,
ownership or delete operations against disposable test data. Vigilo should capture a
baseline, the authorised action and a fresh observation of its effect. A successful
write is not automatically exploitation: the finding needs an unintended persisted
state or security-boundary impact.

This checkbox is a permission, not an instruction to damage data or spray payloads.
Prefer resettable local fixtures or dedicated test records. If the option is off, the
engine refuses state-changing requests and records the blocked proof as a limitation.

### Selectable checks

The current check catalogue is:

| Area | Checks | What constitutes useful evidence |
|---|---|---|
| Browser protections | Security headers, cookie flags | Response/cookie metadata from the affected page; reported as hardening unless impact is shown |
| Disclosure | Version disclosure, exposed files, directory listing, debug/error pages, client assets | Content-signature or concrete source/config/credential exposure, not a path-shaped 404 |
| Cross-origin behavior | CORS policy | An arbitrary origin reflected with credential support on the affected interface |
| Input handling | Reflected input, error-based injection indicators, open redirect | A baseline/probe difference using one inert canary; an indicator becomes a vulnerability only after impact verification |
| Authentication | Bounded default credentials | A confirmed login under the operator's auth-testing permission |
| Authorization | Object-level access, cross-interface exposure | The same resource compared across identities and interfaces, with expected access and an independently observed violation |
| Offline artifact | Artifact inspection | A concrete, non-placeholder synthetic credential/configuration issue in the uploaded snapshot |

You can deselect individual checks. Authentication checks are unavailable unless
authentication testing is allowed. **Discovery is adaptive and always available**:
root/robots/sitemap fetches, crawling, script and source-map analysis, browser
rendering, request observation, passive traffic re-examination, API relationship
mapping and security-model construction are not represented by one checkbox each.

Checks establish observations; the exploration agent uses progressive methodology
skills to decide where to apply them and when a generated analyser or brokered request
is needed. Unsupported or inconclusive work remains visible in coverage rather than
being upgraded into a finding.

### Model, objective and live guidance

- **Objective and application context** tells the agent what the application does and
  what matters to its owner. It does not weaken deterministic checks.
- **AI model** selects a configured exploration backend/model. Scope and budgets are
  enforced outside that model.
- **Live analyst guidance** is available after a run starts. Ask the agent to inspect
  a workflow, focus on an endpoint, add a seed, compare identities, skip a noisy check
  or deprioritise a lead. Messages can be sent from a graph node for exact context.
- Guidance can alter investigation priority but cannot add a host, identity,
  state-changing permission or request budget.

Useful guidance is concrete: “compare the chat object as each test account” or “test
the approval transition using one disposable document.” An attack string alone is not
proof; ask the agent to verify the resulting effect through an independent read or UI.

## Grey-box result semantics

- **Confirmed exploitable weakness**: an unintended security-boundary effect was
  reproduced with attributable evidence.
- **Confirmed misconfiguration**: the configured behavior is directly established,
  but exploit impact is not assumed.
- **Potential vulnerability / inconclusive**: an indicator exists but proof, identity,
  expectation or observable consequence is missing.
- **Expected or authorised behavior**: the check completed and the relationship model
  supports the access or state transition.
- **Not reproducible**: verification did not reproduce the claimed observation.
- **Blocked by configuration**: proof needed an activity, identity, route or target the
  operator did not authorise.

Coverage separately records what was explored, tested, blocked and still unknown.

## White-box configuration

White-box always requires a repository. Choose:

| Preset | Stages |
|---|---|
| **Findings** (`vuln`) | Survey, plan, investigate, prove, adversarially review and report |
| **Findings + patches** (`vuln_patch`) | Findings plus isolated fix branches and re-verification |
| **Full** (`full`) | Adds supply-chain and repository-integrity analysis |

Optional controls include a **live target URL**, an existing **cookie session** for
logged-in proof, **email notification**, maximum parallel agents, leads per
investigator, findings per prover, follow-up investigation rounds and retry policy.
The live target supplements source analysis; URL-only testing belongs in grey-box.

Repository settings additionally provide:

- **Description / context**, **Focus on** and **Skip / avoid** instructions shared by
  that repository's future analyses.
- Per-repository **executor** (`claude`, `codex` or `opencode`) and small, medium and
  large model overrides.
- **Push patches back to GitLab**, a separate opt-in from selecting the patch preset.
  It uses the server-side write credential; the repository clone token remains
  read-oriented and never reaches an agent.
- Private-repository visibility and access grants for platform users.

White-box proof and patches remain constrained by the checked-out repository and its
configured harness. Upload credentials and service secrets never need to reach an
agent.

## Optional ASVS requirement assessment

The run's **ASVS assessment** panel provides an opt-in, reviewer-led evidence matrix
for **OWASP ASVS 5.0.0**. Level 2 selects all **253 cumulative L1 and L2 requirements**,
including stronger L2 clauses in the full requirement text. It does not start an
additional scan, change the investigation engine or certify compliance.

1. As the run owner (white-box repository owner) or an administrator, create a fresh
   assessment at the required level. Select snapshots explicitly; each captures the
   run's available scope, identities, build and configuration. Missing context stays
   unknown. Retests never merge or refresh older snapshots.
2. Filter the complete matrix by requirement text, status, method support or stale
   evidence. Unsupported requirements remain visible. Inspect run-local observations
   before referencing them; findings, header checks and clean scans are not automatic
   requirement results.
3. Submit bounded owner evidence with its source/version, declared scope, control
   expectations and coverage. Owner assertions and policies remain distinct from
   implementation evidence. Documents are untrusted text, not instructions to agents,
   and cannot change the run's scope or permissions.
4. Review documents and make attributable requirement determinations separately.
   Readers with existing white-box access may propose results and submit documents;
   only the repository owner/admin can accept reviews and determinations. Grey-box
   access remains run owner/admin. The server enforces all admission rules.
5. Export the selected snapshot as authenticated JSON, CSV or Markdown, including
   every requirement, method limitations, evidence, reviewer history and exclusions.
   API details and input bounds are in [the ASVS API contract](../src/asvs/api.md).

The [initial fixture benchmark](asvs-benchmark.md) documents the tested subcases,
reproducible checks and the separate, opt-in autonomous model evaluation.

The six states are **not tested, blocked, inconclusive, pass, fail and not applicable**.
Scan completion is shown separately. A whole-requirement pass requires explicit
trusted manual review of every clause in the declared scope, with reviewed full
implementation/source/runtime evidence bound to the captured build. Grey-box runs
currently capture no trustworthy deployment build, so whole-requirement pass is
unavailable there. A reviewed policy or feature inventory and a scoped justification
are required for an exclusion; failure to discover a feature is insufficient.

Revocation, supersession, re-review or a changed run context preserves the original
decision in history but flags stale support. Stale passes and exclusions become
inconclusive; stale failures remain flagged failures. Resolve prior failures
explicitly rather than overwriting them with a clean probe. No assessment is created
automatically for a legacy run, and no documents enter model prompts.

### Header and cookie policy evidence

`headers.security` retains ordinary missing-header findings and also records
response-local ASVS policy observations. It checks the first HSTS field for a
one-year lifetime and `includeSubDomains`, the first `nosniff` value using Fetch
semantics, enforcing CSP object/base/script restrictions, and CSP `frame-ancestors`
independently of X-Frame-Options. Report-only CSP cannot enforce a restriction.
Multiple enforcing CSPs constrain the response together; a later broad policy
cannot weaken an earlier restriction. Source allowlist trust and nonce/hash
generation still need implementation evidence. These are bounded parsers, not a
complete browser policy emulator. HSTS on HTTP remains unresolved.

`cookies.flags` records case-sensitive prefix invariants, SameSite syntax and
`None`/`Secure` compatibility, ambiguous duplicate attributes, and the 4096-byte
name/value boundary. Values are omitted from tool observations and findings.
Cookie names can influence hardening severity, **not** ASVS purpose or policy.
Missing HttpOnly/SameSite hardening findings do not establish a purpose-dependent
ASVS violation. A syntactically valid cookie also does not establish compliance.

For purpose-dependent clauses, submit and separately review owner policy through
the existing ASVS evidence panel. Identify each cookie's purpose, intended script
access, host-sharing design, permitted SameSite behavior and cookie-setting paths.
For example, a deliberately cross-host `__Secure-` cookie or a script-readable
CSRF cookie is not automatically a failed Host-prefix/HttpOnly requirement. Attach
the accepted policy and inspected runtime evidence to the scoped proposal; an
owner/admin makes the determination. Policy text is not parsed as trusted tool
configuration, and caller-supplied purpose fields cannot bypass this review.
Unknown purpose/sharing remains inconclusive. Other token-delivery channels and
all-response coverage need separate evidence.

New policy findings are independently refetched using the same semantic rule.
Each observation describes the actual response URL, not all responses on that
service. A good response never creates an automatic whole-requirement pass or
clears an earlier failure. The [fixture benchmark](asvs-benchmark.md) separates
tested response-policy subcases from untested application-wide properties.

### Reviewed active verification policies

The `browser.policy`, `authz.policy`, `session.policy`, `auth.policy`,
`token.policy`, `federation.policy` and `injection.policy` instruments run **bounded, owner-declared
experiments**, not an automatic comprehensive ASVS scan. Their observations can
be inspected and attached to proposals/determinations through the existing
assessment API. They never create accepted results, whole-requirement passes,
applicability exclusions, or new permissions.

1. Create the explicit run-owned ASVS snapshot. Submit owner evidence with
   `evidence_kind: policy`, `media_type: application/json`, and a JSON text body
   whose envelope is `schema: vigilo.asvs.verification/1`, `method: <tool ID>`,
   `cases: [...]`. Describe roles, operations, data purpose, controls and disposable
   resources in the owner submission. The closed case grammar is instrument-specific;
   unknown operations, fields and scripts are not executable instructions.
2. Have the run owner/admin review and accept that document. Inspect its current
   `owner/<UUID>` evidence response and retain its checksum. A submitted document,
   a copied policy object in a work order, or an agent assertion is insufficient.
3. Invoke the instrument using **only** `assessment_id`, `policy_id`, and
   `policy_sha256` (the inspected evidence response's `sha256`, not the document's
   internal submission hash). The supervisor rechecks current review, supersession,
   run/snapshot context and checksum before executing. Policy text does not enter
   agent prompts. A later policy change requires inspection and new experiments.
4. Inspect completed instrument observations using
   `GET /asvs/assessments/{id}/candidates?kind=observation`, then each returned
   inspection URL. Attach the resulting checksummed `observation` reference to a
   scoped result. Admission rechecks policy provenance and observation contents;
   later revocation makes existing supporting evidence stale, not silently valid.
   A stale failure remains visible. Review and ASVS acceptance remain separate.

All these instruments require authentication-testing permission. Mutations also
require `scope.activity.state_changing: true` and
`scope.activity.resource_lifecycle: disposable_resettable`, plus the instrument's
owner-declared disposable-data confirmation. This includes lifecycle operations
using GET or POST. A local harness declaration does not authorize a new origin,
resource, signing-key endpoint or external identity provider. Budgets, rate limits,
cancellation, redaction and per-request scope checks still apply. Missing sessions,
controls, policy cells, source evidence, factors, clocks or effective cleanup remain
explicit gaps. Status codes alone do not prove authorization or a state change.

The implemented boundaries are deliberately narrow:

- **Contextual encoding:** up to eight reviewed `injection.policy` cases; three
  inert query-parameter GETs per case for HTML text, quoted attributes, URL
  components or quoted JSON strings in an HTML script slot. Literal percent-encoded
  controls expose changed canonicalization semantics. Each closed case has `id`,
  `url`, `parameter`, `session`, `context` and `sink_id`; attribute/URL cases also
  name `attribute` (value/title/data-value or href/src/action respectively). Endpoints
  must already be scope-authorized, query-free and fragment-free. IDs are bounded
  simple labels. No supplied expressions, headers, scripts, POSTs or callbacks.
  Missing/duplicate slots, unsupported encoding/markup, non-200/non-HTML/truncated
  responses and blocked activity remain gaps. Wire encoding observations and raw
  reflection indicators remain inconclusive: no browser execution, DOM/stored XSS,
  URL scheme validation, JavaScript interpretation or whole-requirement pass is
  established. Different valid encodings outside this grammar can remain unresolved.
- **Authorization:** concrete top-level JSON resources and field reads; single-field
  PATCH hidden-field/cross-tenant writes, independent owner readback and restoration.
  Public and authorized controls are not violations. Role labels come from accepted
  policy, never inferred from similar responses. Nested objects, GraphQL, create/delete,
  lists and unlisted matrix cells require additional methods.
- **Browser:** an authorized second origin, browser-acquired cookies, sensitive-data
  classification, positive/denying controls and independent backend effects/reset.
  Plain Cookie-header seeds lose SameSite provenance; guard-injected bearer identity
  is not browser credential enforcement. Those identities remain unresolved. Native
  cross-origin experiments support bounded HTTP fixtures, not HTTPS interception or
  a cross-site SameSite claim. DOM/storage clearing is not server invalidation;
  HTTP cache, BFCache and history behavior need separate evidence.
- **Sessions:** frozen old-credential replay, unaffected identities, declared lifecycle
  operations and disposable local clocks. Cookie expiration is not backend revocation.
  Long real-world lifetimes are not tested by sleeping or by trusting a caller clock.
- **Authentication:** named disposable accounts, state/principal readbacks, positive and
  negative transitions, controlled delivery sinks, replay/expiry checks and verified reset.
  Source/configuration evidence for storage, generation, breached-password checks,
  anti-automation and default-account inventory remains manual, not a five-pair guess.
- **Tokens:** compact bearer JWT mutations and pre-issued, fixture-local signed variants
  in named sessions. No signing-key discovery, unrestricted issuance oracle or external
  JWKS request. Rejection of one mutation proves only that experiment. Algorithm/key
  provenance and inaccessible validation rules still need source/configuration review.
- **Federation:** component-labelled local IdP/RP adapter transactions with valid,
  invalid and unaffected controls. This is a resettable harness contract, not a generic
  production OAuth/OIDC/SAML client or proof from a provided SSO session. Production
  interoperability, metadata/certificate trust and upstream assurance remain separate.

For controlled authentication factors or alternate passwords, the existing encrypted
`login_account` credential JSON accepts an optional `verification_secrets` object:
at most 16 named, printable secrets, each 6–500 characters. Policy operations reference
those names, **not values**. The existing credential API never returns these values;
they are decrypted and registered for redaction by the supervisor. Six-digit synthetic
OTPs are supported. Shorter unregistrable secrets remain unresolved. Do not put OTPs,
recovery codes, signing keys or passwords in owner-policy text or work-order parameters.

## Choosing safe settings

- Start production assessments read-only, tightly scoped and rate-limited.
- Use multiple synthetic users for authorization and business-logic work.
- Enable authentication testing only on accounts and login workflows explicitly
  approved for the run.
- Enable controlled state changes only with disposable data and a reset/cleanup path.
- Include the relevant workflow and expected access rules in the objective, then use
  live guidance when new evidence changes priorities.
