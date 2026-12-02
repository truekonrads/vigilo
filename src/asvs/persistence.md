# ASVS persistence contract (task-002)

`src.asvs.models` registers two opt-in tables on the existing platform Base.
The catalogue import remains stdlib-only. No legacy run gets an assessment or
result automatically, and there is no second engine, owner, ACL, or API here.

## Assessment boundary

`ASVSAssessment` has exactly one real cascading run FK: `mode=whitebox` requires
`run_id`; `mode=greybox` requires `greybox_run_id`. The other must be null.
Read/write authorization MUST resolve that parent and use its existing ACL
(white-box repository grants/privacy/admin; grey-box run owner/admin). Neither
`created_by` nor result `actor_id` grants access. Those are required user FKs for
attribution; user deletion is restricted rather than erasing attribution.

The immutable snapshot binds `standard_version`, exact `catalogue_checksum`,
cumulative `selected_level` (1/2/3), `scope`, `identities`, `target_build`, and
`configuration`. Each context field must explicitly be either
`{"status":"known","value": ...}` or
`{"status":"unknown","reason":"not captured by this run"}`. No defaults hide
missing context. Known scope should describe included/excluded surfaces; known
identities should describe tested roles/account labels, never credentials;
build should capture commit/artifact/deployment identifiers and configuration
should capture relevant target and test settings, never secrets. Unknown build
does not assert equivalence with any other unknown build.

Create and flush a snapshot before adding its results. Every retest (even on
the same run) creates a fresh snapshot ID; there is deliberately no per-run
uniqueness constraint, automatic lookup/reuse, or merge across snapshots.
Changes in scope, identity, build, or configuration require a new snapshot.
Do not silently refresh an existing snapshot from mutable target/job settings.

## Results and history

`ASVSResult` is an append-only record keyed by assessment, exact catalogue
requirement ID, `kind` (`proposal` or accepted `determination`), and positive
`revision`. Each kind has its own revision sequence per requirement. The unique
constraint rejects concurrent duplicate revisions; the next service must use
transactional conflict handling, never overwrite a conflicting row.

Every record contains `state` (`not_tested`, `blocked`, `inconclusive`, `pass`,
`fail`, `not_applicable`), rationale, attributable `actor_id`, timestamp,
`evidence_refs` array and `subresults` array. Each subresult has an explicit state
and may retain identity, method, location, clause, rationale and evidence refs.
Mixed pass/fail/blocked observations must remain intact; an aggregate state does
not replace them. Evidence refs are JSON descriptors, e.g. kind, run-local ID,
content checksum/version, and scope; they are NOT evidence admission or proof.
Use a proposal record ID in a descriptor when accepting/revising a proposal so
the review's source can be inspected. A determination is a full decision record,
not a mutable flag on a proposal. Its actor is the accepting reviewer, not the
agent that proposed it. Corrections append another full revision and rationale.

For an assessment's selected requirements, the historical accepted state is the
highest determination revision; if none, derive `not_tested`. Task-005 derives a
separate effective state after checking current support/context (see `api.md`).
Stale pass/exclusion support becomes inconclusive, while a stale failure stays a
flagged failure. This never mutates the accepted row, stored evidence copies or
resolution history. Database errors are not evidence revocations. Proposals alone
never change accepted state. This needs zero rows for untouched requirements
(253 at L2). Never infer acceptance from findings, method mappings or completion.
The service/API task must enforce reviewer permissions, scoped evidence
existence/ACL/integrity, rationale for applicability, sufficient whole-requirement
support, resume idempotency and revision ordering. This schema does not decide
those policies or automatically compute any verdict.

## Immutability and lifecycle

Normal SQLAlchemy Session/AsyncSession flush rejects updates/deletes of either
model. JSON is recursively frozen after flush and load (mapping/tuple); nested
mutation fails instead of silently disappearing. Session bulk UPDATE/DELETE
(ORM or table expressions), legacy bulk updates, and direct Connection
UPDATE/DELETE expressions are rejected too. Raw SQL and bulk insert APIs
are administrative interfaces outside validation; use `add`/`add_all` and
flush for validated writes. This is an application
immutability boundary, not a tamper-proof database/audit system or DB trigger.

Run deletion is the intentional exception: database FKs cascade all snapshots
and history, and both existing run-cleanup paths explicitly remove them for
SQLite installations without FK enforcement. The internal cleanup hook's private
execution option is only for already-authorized parent deletion, never exposed
to request input. Exporting frozen JSON requires conversion to plain JSON
containers by the later serializer. Migration 0026 is additive and reversible;
like existing migrations it tolerates tables created by baseline/reconciliation.

## Owner evidence (task-004 / migration 0027)

`ASVSOwnerEvidence` is a third append-only model, on the same Base and cascading
assessment FK. It stores requirement-linked `submission` and `review` events with
authenticated actor user FK and server UTC time. `payload` is FrozenJSON, retaining
redacted untrusted text, provenance, source/version/checksums, declared roles,
features, expectations, scope, coverage, build commit and snapshot binding.
Original source bodies are not retained. Sources are labels, never paths/URLs to
resolve. Input bounds and admission/ACL rules live in `api.md` and `owner.py`.

A submission's `stream_id` is its own ID and revision is zero. Reviews share that
submission ID as `stream_id`, with positive monotonically increasing revision;
unique `(stream_id, revision)` prevents cross-process lost review writes. Optional
`supersedes` is unique so one old submission cannot acquire concurrent successors.
The service resolves both kinds of reference within this assessment/requirement;
these UUID columns do not introduce additional ACLs. Revisions never mutate bodies
or old reviewer decisions. Current evidence admission requires the highest review
revision to be accepted and the submission not superseded. Results capture complete
redacted immutable submission/review copies, so later rejections/version changes
cannot rewrite historical decisions. The existing accepted result and explicit
failure-resolution histories stay intact; current document review is not a result.

All existing immutability guards and both FK-on/FK-off parent-cleanup paths include
this table. Migration 0027 is additive/reversible and create_all tolerant. Client
IDs and request hashes preserve actor/resource/payload idempotency. Human reviewer
classification/coverage/attestation is the semantic trust boundary, not proof from
the schema that uploaded text is implementation or that a control exists.
