# ASVS run assessment API (tasks 003–004)

All routes use the platform active-user bearer authentication. No startup,
completion hook or read creates assessments. Both pipelines can call the same
`src.asvs.service` functions with an authenticated user and existing AsyncSession;
there is no model/agent auto-acceptance hook.

## Routes and inputs

* `GET /asvs/runs/{mode}/{run_id}/assessments`: list immutable snapshots.
* `POST /asvs/runs/{mode}/{run_id}/assessments`: explicit opt-in or fresh retest.
  Body: `{"id":"<client UUID>","standard_version":"5.0.0","selected_level":2}`.
  `mode` is exactly `whitebox` or `greybox`. The server pins the catalogue checksum.
  No caller-provided scope/build/configuration claims are admitted. Grey-box uses
  **run** scope, base URL, account IDs, cookie-presence, limits, checks and model
  fields, not its mutable target. Build is explicitly unknown. White-box captures
  `Run.commit_sha` when present; scope, identities and configuration are explicitly
  unknown because the parent has no corresponding immutable run fields. Neither
  mutable Job nor Repository settings substitute for those missing snapshots.
* `GET /asvs/assessments/{id}`: assessment plus every selected requirement's full
  text, accepted state/revision and full proposal/determination history. L2 has 253
  rows, including untouched derived `not_tested` rows with empty history.
* `GET /asvs/assessments/{id}/evidence/{kind}/{reference_id}`: inspect a resolved,
  redacted, checksummed partial observation. Allowed: grey-box `exchange/<integer>`;
  grey-box `observation/<UUID>` from completed registered policy work orders;
  white-box `report/report`; either mode `proposal/<UUID>` or reviewed `owner/<UUID>`.
  No URL, arbitrary filename or finding-verification resolution.
* `POST /asvs/assessments/{id}/requirements/{requirement_id}/{kind}`:
  `kind` is exactly `proposal` or `determination`. Example body:

  ```json
  {
    "id": "<client UUID>",
    "expected_revision": 0,
    "state": "inconclusive",
    "rationale": "Only the observed response has been reviewed; other clauses remain open.",
    "evidence_refs": [],
    "subresults": [{
      "state": "blocked",
      "method": "manual_review",
      "scope": "Only the /account response in this run",
      "identity": "unknown",
      "clause": "The unverified remaining header clauses",
      "rationale": "No reviewed implementation evidence has been supplied for these clauses.",
      "evidence_refs": []
    }],
    "resolves": [],
    "resolution_rationale": null
  }
  ```

  Evidence input is **only** `{assessment_id, kind, id, sha256}` copied from the
  evidence inspection response. Admission resolves the real run-local source
  again and compares checksums; callers cannot assert text, exchange lists,
  verification status, source paths or reviewer attribution. A proposal reference
  must also match the receiving requirement. It is a review source, not independent
  proof of a failure.

Unknown properties are rejected at every input level. Methods are the bounded
labels `manual_review`, `scan_report`, `http_observation`, `headers.security`,
`cookies.flags`, `browser.policy`, `authz.policy`, `session.policy`, `auth.policy`,
`token.policy`, `federation.policy`, `injection.policy`: these describe observations, NOT a claim of whole-requirement
verification. Each subresult requires scope (12–2000 characters), rationale
(20–4000), identity, clause and state. Overall rationale is 20–8000 characters,
1–40 subresults, at most 20 evidence references total. White-box identity is
`unknown`; grey-box additionally allows `anon`, captured account UUIDs and
`provided-cookie` only if that run captured a credential. Semantic role names
are not manufactured from account IDs. Unknown roles fail closed.

### Active policy observations

Policy instruments require inspected, separately accepted snapshot-bound owner
JSON evidence (`schema: vigilo.asvs.verification/1`, `method`, `cases`). A work
order pins `assessment_id`, `policy_id` and `policy_sha256` from the current owner
evidence inspection, not a caller-provided policy object. The supervisor resolves
and checks current review, checksum, supersession and run context before activity.
Policies never grant scope, mutation, authentication or external IdP permissions.

List candidates with `GET /asvs/assessments/{id}/candidates?kind=observation`
and inspect each reference before proposing a scoped result. For this kind,
`after`/`next_after` is an offset in creation-version/ID order (not a graph-version
cursor); multiple observations can share a graph version. Admission verifies
the persisted observation checksum, completed work order, registered method and
server-owned policy reference, then resolves that same reviewed policy again.
Revocation or changed context makes previously supporting evidence stale; a stale
failure is not cleared. No automatic ASVS determination is created.

See [operator workflow and instrument limits](../../docs/assessment-options.md#reviewed-active-verification-policies).

## Access, decisions and concurrency

Read/propose follows existing run ACL: white-box repository privacy/shared grants,
grey-box run owner/admin. Creating snapshots and accepting determinations requires
white-box **repository owner/admin**, or grey-box run owner/admin. A repository
reader does not become a reviewer by creating a proposal. Actor/creator IDs and
timestamps always come from the authenticated server context. Grey-box feature
flag enforcement applies even to direct assessment/evidence IDs.

Six states are preserved: `not_tested`, `blocked`, `inconclusive`, `pass`, `fail`,
`not_applicable`. Proposals never affect accepted state. Acceptance is always a
separate attributable determination. Partial scoped pass/fail/blocked subresults
remain separate. An accepted aggregate failure and decisive accepted subresults
need existing observation evidence, not just a proposal. An aggregate other than
fail/inconclusive cannot conceal mixed failing subresults.

Whole-requirement pass proposals remain rejected. Accepted pass requires the
explicit trusted manual attestation and reviewed full implementation evidence
described below. `not_applicable` (including scoped subresults) requires a
same-requirement reviewed policy or feature inventory plus scoped justification.
Missing discovery/documentation remains a gap, never automatic exclusion.

Append-only revisions are separate for proposal and determination per requirement.
`expected_revision` must equal the current revision of that kind; stale writes get
409. The existing DB unique revision constraint is the cross-process race guard;
the existing SQLite writer lock serializes in-process writes. Constraint/write
contention returns 409, not an overwrite. Client UUIDs are idempotency keys: exact
retries by the same actor for the same resource return the original record; changed
payloads, actors or reused UUIDs get 409. A concurrent loser may reload/retry the
same UUID. Evidence changes after a successful write do not invalidate exact
resume retries; the accepted immutable evidence copy remains inspectable.

Outstanding accepted failures include failing subresults even under an inconclusive
aggregate. A later non-fail decision must explicitly list **all outstanding failure
decision UUIDs** in `resolves`, with `resolution_rationale` (40–8000 characters).
Previously resolved history remains intact. This is a reviewed correction/dispute,
not a clean-scan overwrite or a claim of a proven fix.

Result storage uses the existing immutable model. The final stored subresult
is server-only `record_type=review_context`: request hash, resolution UUIDs and
rationale (with redundant state to satisfy the existing storage invariant). It is
audit metadata, **not an observed clause**. API serialization separates this into
`review_context`, leaving `subresults` as observations only. Direct model consumers
must likewise exclude it from observed clause counts. It cannot be supplied by callers. History
ordering is per-kind revision, not one global proposal/determination timeline.

## Evidence boundaries / limitations

Exchange admission checks real existence, parent run and completed/nonblocked
status, then captures only redacted URL, identity, method, tool, time, status and
response headers. Bodies and caller-asserted finding verification are not trusted.
White-box report admission uses the existing no-symlink, run-local deliverable
reader with one fixed filename and 256 KiB limit. Reports remain untrusted candidate
observations interpreted by the reviewer, not verified source or proof of pass.
Both sources are checksum-versioned redacted copies; report source bytes also have
a server-calculated SHA-256. New observation admission rejects a parent run context
that has changed since the assessment snapshot (409; create a fresh assessment),
while old history remains readable. Redaction uses existing registry/structural patterns,
not a guarantee that arbitrary unlabeled secrets can be recognized. Content is
bounded, partial and never executed. No remote fetch or arbitrary file-path read.

These are application audit/ACL controls, not tamper-proof DB triggers or proof
that a human actually examined a response. Authenticated owner/admin review is the
existing trust boundary. No UI, binary uploads, legacy backfill, pipeline engine
changes, applicability discovery or cross-snapshot merging is implemented here.
Unknown build snapshots are not declared equivalent. Live PostgreSQL contention
was not exercised; public concurrency tests use file SQLite/WAL with real HTTP
requests and separate request sessions.

## Owner intake, review and UI/export contract (task-004)

`POST /asvs/assessments/{id}/requirements/{requirement_id}/owner-evidence`
admits a bounded JSON text attachment, not multipart files or external references:

```json
{
  "id": "<client UUID>",
  "source": "Owner source/configuration review bundle",
  "version": "commit-or-document-version",
  "supersedes": null,
  "media_type": "text/plain",
  "text": "Untrusted textual document or configuration contents",
  "evidence_kind": "source",
  "coverage": "full",
  "build_commit_sha": "<40 lowercase hex matching this run commit, or null>",
  "scope": "All declared application surfaces and requirement clauses",
  "roles": ["owner-declared application user"],
  "features": ["browser application"],
  "expectations": "Owner expectations describing intended control behavior."
}
```

Media types: `text/plain`, `text/markdown`, `application/json`, `application/yaml`.
Text is at most 65,536 UTF-8 bytes (and characters); NUL/control bytes rejected
except newline/tab/CR. Nothing is parsed as executable configuration, executed,
fetched or opened as a path. Source/version are labels only. `roles`/`features`
are at most 40 labels of 120 characters each and never add identities, permissions
or target scope. Expectations are 20–4000 characters. Strict unknown-key rejection
applies. Evidence kinds: `assertion`, `policy`, `feature_inventory`, `implementation`,
`source`, `runtime`. Coverage defaults to `partial`, not an inferred verifier.

The response is an immutable event with server `actor_id`, `created_at`,
assessment and requirement IDs, and a `payload` containing redacted text and
metadata, SHA-256 of original UTF-8 source bytes, redaction version, snapshot hash,
redacted-content checksum `sha256`, `untrusted: true`, and request hash. Original
unredacted bodies are not stored. Redaction uses registry/URL/JSON-key/HTML patterns;
unlabeled secrets may remain. UI MUST render content as untrusted escaped text,
never HTML, instructions, executable code or agent prompt context.

Read/propose permission permits submissions only. Owner/admin review is separate:
`POST /asvs/assessments/{id}/requirements/{requirement_id}/owner-evidence/{evidence_id}/reviews`

```json
{
  "id": "<client UUID>",
  "expected_revision": 0,
  "sha256": "<submission payload.sha256>",
  "decision": "accepted",
  "coverage": "full",
  "rationale": "Reviewer justification of provenance, implementation and declared coverage."
}
```

Decision is `accepted` or `rejected`; coverage defaults `partial`. Review rationale
is 40–4000 characters. Full coverage review is allowed only for a submission
declaring full `implementation`/`source`/`runtime` evidence, never policy/assertion/
feature inventory. Review revision starts at 1, with optimistic revision checking
and a DB unique stream/revision race guard. Actor/time are server-derived.
Both endpoints are actor/resource/payload-idempotent; changed retries return 409.
`supersedes` creates a new immutable version of the same source/requirement/snapshot;
forked successors are rejected. All old submissions/reviews remain inspectable.

`GET /asvs/assessments/{id}` now additionally exposes `snapshot_sha256` and
`owner_evidence_history` (submissions and reviews, including rejected/superseded).
Order review events by `revision` within their `stream_id`, not arrival time.
UI/export must keep these distinct from accepted requirement decisions and never
derive pass/applicability from the existence of a document. Empty history means
missing documentation. Matrix accepted state still derives only from determinations.

After acceptance, inspect `GET /asvs/assessments/{id}/evidence/owner/{evidence_id}`.
Copy its `{assessment_id,kind,id,sha256}` into a result as before. It resolves the
current accepted review, enforces requirement/snapshot association and binds the
redacted immutable submission AND review into the result copy. Unreviewed/rejected/
missing/foreign sources are rejected; superseded evidence gets 409. Re-review changes
the resolved checksum, so stale references get 409. Existing result copies and exact
result retries remain immutable even after rejection/supersession. This preserves
history, not a claim that an old determination remains valid forever after revocation.

### Trusted full manual pass

A `determination` with `state: pass` must additionally include:

```json
"attestation": {
  "full_requirement_text": "<exact complete selected catalogue text, including stronger clauses>",
  "scope": "<exact declared scope of supporting reviewed evidence and every subresult>",
  "snapshot_sha256": "<GET assessment snapshot_sha256>",
  "all_clauses_and_scope_verified": true,
  "implementation_source_or_runtime_reviewed": true,
  "no_unresolved_subcases": true
}
```

All referenced evidence must be accepted full implementation/source/runtime owner
evidence, with matching snapshot, declared scope and `build_commit_sha` matching
the captured run commit. Every submitted subresult must be manual-review pass.
Policies/assertions/inventories, report/header/scan observations, partial coverage,
blocked/failing/inconclusive subcases, unknown/mismatched build or scope and dangling
references cannot enable pass. Pass requires explicit `resolves` and resolution
rationale for all outstanding prior failure AND blocked decision IDs (including
blocked subcases under another aggregate); resolving failures alone is insufficient.
Grey-box currently captures no build identity, so full pass remains unavailable
there; do not silently equate unknown builds. White-box unknown scope is not filled
in or widened: the review attests only its explicitly declared scope, not all
possible application surfaces.

**Semantic proof is not supplied by this schema.** A trusted owner/admin is
explicitly attesting that the uploaded source/runtime/implementation material
really covers all requirement clauses for the declared scope and captured build.
The server cannot tell whether source-like prose actually implements a control,
or whether a human really read it. Classification, coverage and full manual review
are this explicit human trust boundary, not an automated compliance verifier.
No docs or result bodies are inserted into pipeline agent contexts.

## Complete matrix, reports and exports (task-005)

Both modes use one read model and the same active-user/run ACL. Reading any route
never creates an assessment or determination. `GET /asvs/assessments/{id}` includes:

* `assessment`: immutable scope, identities, build/configuration, standard/level,
  catalogue checksum, creator and timestamps; `snapshot_sha256` is its binding.
* `requirements`: **all** cumulative selected requirements (253 at L2), full text,
  minimum level, per-mode `method_support` (`partial` or `unsupported`, with
  reviewed methods, scope and limitations), revision, applicability and history.
  Unsupported requirements are not filtered out or automatically excluded.
* `state` is the **current/effective** state; `accepted_state` is the original
  highest accepted determination state (or `not_tested` with no determination).
  `stale` and `stale_reasons` qualify revoked/superseded/changed support, and
  `context_stale` at the root identifies changed parent run context. No DB writes
  are made by deriving these fields; immutable history retains the original
  decision, reviewer, timestamps, evidence copies and original review version.
* `applicability` is `excluded` only for a current justified `not_applicable`;
  `applicable` for current pass/fail, otherwise `undetermined`. Missing discovery
  or stale exclusions never establish inapplicability.
* `totals` has all six states and sums to `selected_count`, including exclusions.
  `stale_count` is an overlapping diagnostic, **not** a seventh state.
  `scan_completion` is the parent status with `independent_of_asvs: true`; a
  completed scan is not complete ASVS coverage, a percentage pass or certification.
* `provenance` includes upstream source/version/tag/commit/checksum, OWASP
  attribution and CC-BY-SA-4.0 license/URL. `owner_evidence_history` remains
  distinct from verdicts. `permissions` exposes read/propose/submit_evidence/
  determine/review_evidence/export ACL booleans; these are not a promise that an
  otherwise invalid or stale-context write will pass evidence admission.

Current support is checked against the latest owner review ID and decision,
successor submissions, and captured run context. Re-review (even acceptance again)
requires a new determination to bind that review. Changed/missing report or HTTP
observations are also flagged. Stale decisions become `inconclusive`, except a
historical `fail` remains a flagged failure, never a clean result. Totals count
the effective state. Exact historical result retries still return the old decision.
Only expected evidence-availability HTTP errors qualify as unavailable sources;
database/infrastructure errors propagate rather than appearing as stale support.

Authenticated downloads:

* `GET /asvs/assessments/{id}/export/json`: the complete API read model.
* `GET /asvs/assessments/{id}/export/csv`: one row per selected requirement;
  structured context/provenance/methods/history/evidence/totals are JSON cells.
  Requirement-linked owner history is included, with all review versions.
* `GET /asvs/assessments/{id}/export/md`: escaped full matrix and history.

Downloads use UUID-derived attachment names, `no-store`, and `nosniff`. CSV uses
standard double-quote/newline escaping and apostrophe-neutralizes formula prefixes
`= + - @`, including whitespace/BOM bypasses. ASVS Markdown escapes HTML and
Markdown metacharacters, including pipes/links/images; evidence is untrusted text.
Owner text retains the existing 65,536-byte bound; report evidence retains its
256-KiB bound, HTTP observations remain header-only and admitted evidence remains
bounded to 512 KiB. Report/export output is capped at 16 MiB UTF-8; oversized output
returns 413, **never a silently truncated supposedly complete matrix**. The normal
assessment API still exposes immutable history. Original unredacted owner bodies
are never exported; checksums/version metadata are retained. Registry/structural
redaction is not a guarantee that arbitrary unlabeled secrets can be recognized.

Existing report surfaces:

* `GET /runs/{run_id}/report` (white-box)
* `GET /greybox/runs/{run_id}/report`
* `GET /runs/{run_id}/artifacts/report_md` (white-box download)
* `GET /greybox/runs/{run_id}/report/download`

Without assessments these retain legacy response/body behavior. With assessments,
default reports append a snapshot index (and JSON reports add `asvs: [...]`). Pass
`?assessment_id=<UUID>` to append the full selected matrix; JSON report responses
add `asvs: {complete read model}`. An ID belonging to another run/mode returns 404,
even if the user can read both. Nothing selects or merges an implicit latest build.
Existing scan `exists`/`status`/generation fields retain their original meaning;
an explicitly selected ASVS section can be read/downloaded before a scan report is
ready. ASVS-composed Markdown reports redact the original scan body as well and
enforce the output bound. If parent context changed, the scan body is explicitly
omitted instead of combining a potentially different build with the historical
snapshot. Other artifacts and ZIP bundles remain unchanged.

UI hand-off (no UI implementation here): `candidate_evidence.url` points to
`GET /asvs/assessments/{id}/candidates?after=<integer>`: a bounded 100-item page of
run-local grey-box exchanges, safe URL/method/identity, eligibility and authenticated
inspection links, with `next_after` or null. White-box returns the fixed report
inspection link; inspection determines whether the report is available. Grey-box
also exposes the existing findings API link. Findings, their verification claims,
reports and method mappings are **candidates**, never automatic ASVS verdicts or
full pass support. No response bodies/credentials are returned by discovery.
Inspection returns the checksum/reference to submit for real evidence admission;
an owner/admin must separately review and determine. Owner submission/review and
proposal histories are already available in the complete read model. Grey-box
feature-flag checks apply to exports and candidates as well as assessment reads.

## Input boundary inventory (ASVS-13)

`POST /asvs/assessments/{id}/input-boundaries` is a read-only reconciliation,
not a scan or result-writing operation. It uses the existing run ACL and accepts
`{"evidence_refs": [...], "after": 0}`. Supply at most 20 distinct `owner`
references from evidence inspection. Each must still be accepted, checksummed,
snapshot-bound JSON `source` or `runtime` owner evidence. `assertion` and
`feature_inventory` bundles are also accepted for relevance triage only; they
never substitute for source/runtime correspondence. Unknown fields fail closed.
No source file or target endpoint is executed or fetched.

An owner inventory's `text` contains this bounded schema (up to 40 boundaries):

```json
{
  "schema": "vigilo.asvs.inputs/1",
  "boundaries": [{
    "endpoint": "/search",
    "method": "GET",
    "name": "q",
    "location": "query",
    "context": "html_text",
    "identity": "controlled application user",
    "source_file": "app/search.py",
    "source_line": 37,
    "sink": "render search result",
    "reachability": "reachable"
  }]
}
```

Omit source location/sink on runtime bundles. `endpoint` is a path without query
or fragment. Locations are query/form/body/path/header/cookie/argument/params;
contexts are unknown/html_text/html_attribute/url/javascript/dom/sql/command/
template/xml/deserialization/other. Reachability defaults to `unknown`, identity
defaults to `unknown`, and neither is inferred from absence of runtime discovery.
Source paths are labels, never filesystem read requests.

The response retains every selected boundary and its current owner reference,
scope, gaps and opposite-source `corresponding_refs`. Correspondence requires an
exact endpoint/method/name/location/context/identity/sink-family and declared scope match,
known matching snapshot commit, complete source sink location and declared
reachability. Different builds/scopes, unknown context/identity and source-only
or unreachable sinks remain gaps. These are **reviewed owner inventories**, not
automatic verification of their declarations or evidence of safe controls.
Every row remains `inconclusive` with `control_verification_missing`.

Grey-box also returns a page of up to 100 discovered parameters and 100 documented
API operations from this run. Documentation is not proof that an operation was
invoked. Parameter values, credential samples and response bodies are omitted;
unknown context/source correspondence stays explicit. Use `next_after` as `after`
for the next page, keeping selected owner references pinned. White-box has no
automatic runtime surface inventory; use reviewed runtime bundles and retain
unobserved source boundaries. Missing/empty inventories never imply completeness
or inapplicability. Responses obey the existing export size cap. No ASVS result
is created, and existing `manual_review` plus inspected owner references remain
the route for attributable requirement-level review.

### Specialist sink follow-ups (task-008)

Optional `sink_family` identifies ldap/xpath/jndi/mail/memcache/latex/
prototype_pollution/type_confusion. The response's `specialist_gaps` keeps all
eight families visible. A concrete `queued_method` is selected only with
reviewed source location/sink evidence linked to the known snapshot commit.
Unlinked builds, assertions alone, runtime signals alone, owner inventory alone
and unknown technology remain distinct triage states with required follow-up
evidence. Absence of a family is `relevance_unknown`, never `not_applicable`.

Contradictory source-unreachable and runtime-reachable declarations for the same
known-build, scoped input and sink are flagged for review rather than merged;
their method is not queued until resolved. Reachability remains a gap where it
is unknown or declared unreachable. These are comparisons of **reviewed owner
declarations**, not independently traced source behavior. Methods are follow-up
labels, not executable tool IDs. Every specialist row is `not_tested` with
`target_method_not_implemented` and `automatic_execution: false`. No specialist
payload, callback, work order or applicability determination is created.
