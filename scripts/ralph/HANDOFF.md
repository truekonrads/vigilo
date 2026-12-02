# ASVS checkpoint — feat/advs

## Stop point and authorization

On 2026-12-02 the user requested: “Don’t develop further. Commit this code in a feat/advs along with Ralph skills and instructions for future agent to complete the work”, then “Push”. This is an unfinished checkpoint, not a completed feature or a release. Do not resume implementation without a new request. No deployment or production migration is authorized by this checkpoint.

## Recovery provenance

The original implementation thread is https://ampcode.com/threads/T-f341a0cd-f186-4764-a365-df622d76d1f6. Its model stopped with a cyber-policy/hardware-key authentication error and could not receive a packaging request. The packaging thread is https://ampcode.com/threads/T-1b2e4ed1-efc0-4da8-b58e-f3c931b34c36.

Code was recovered from the original thread's saved Changes capture `cap_01a236063a4b74cdbc65ad0f777a8668`, relative to main commit `646760e56b038c9988d550b2e12117c7dca871a8`: 85 files, no deletions or skipped files. This branch preserves their final contents, including formerly untracked browser/query/TLS files. It does not reproduce the original thread's intermediate local Git history. No application code was developed during packaging.

The upstream Ralph skill, reference and helper are bundled under `.agents/skills/running-ralph/`; see its provenance file. Current and archived journals are under `scripts/ralph/`.

## Feature state

- P0 / ASVS-01–05: completed in the original thread.
- Bounded P1 / ASVS-06–12: completed in the original thread, with broader browser/source/federation gaps still partial. This was not an ASVS Level 2 compliance claim.
- Active P2 / ASVS-13–21: `20261202-074614-asvs-p2-deeper-technical-assurance-13-21-ea1168`.
- 36 leaf tasks; only `task-001`, `task-002`, and `task-008` are completed in the recovered export, last updated 2026-12-02 at 08:41:04 UTC. Do not mark unfinished tasks complete merely because their files exist.

Portable state recovered directly from the source checkout:

- `state/p2-task-graph.json`: feature description, task descriptions, dependencies, completion states, patterns and progress. Use this as the recovery source of truth, not the setup manifest's historical wording.
- `state/p2-plan.json`: original plan and acceptance/verification requirements.
- `state/p2-created.json`: original plan-key to task-ID mapping.
- `parent-task-id.txt` and `progress.txt`: feature pointer and human-readable journal.

The helper stores mutable task state in hidden `refs/ralph/features/<id>` and `refs/ralph/active`; those refs and their intermediate history were not recovered or pushed. A fresh clone can read the exported graph without any hidden refs. To use the helper, follow the reconstruction guidance in the bundled skill. Do not rerun an old setup script blindly or duplicate an existing feature. Historical “no push authorized” statements in the exported plan describe the old implementation phase; the user separately authorized this checkpoint push only.

## First work when continuation is requested

Read the journal and task graph, inspect the recovered code and rerun relevant tests before deciding what is complete. The task graph retains all remaining task descriptions and dependencies.

1. **task-003 — DOM/stored execution:** `src/greybox_web/tools/browserinjection.py`, its fixture/test, and registry/admission edits exist. The source thread reported 20 tests passing before a later patch changed the execution marker to the declared SVG sink and added redirect/unrelated-execution controls. That latest patch was not retested in the transcript. Retest the current files; preserve HTTP/disposable-only and cleanup boundaries.
2. **task-004 — bounded query:** `bounded_query` in `src/greybox_web/tools/injection.py` and `tests/greybox_web/test_querypolicy.py` exist. The source subagent reported 66 targeted tests passing, but parent integration was unfinished. Check registry, `src/asvs/verification.py` method admission and `ResultInput.bounded_methods` before claiming end-to-end support for `injection.query_policy`.
3. **task-017 — guarded TLS negotiation:** changes in `src/greybox_web/netcap.py` and `tests/greybox_web/test_tls_negotiation.py` exist. The source subagent reported 66 targeted tests passing. Policy/matrix/mTLS work and task completion remain open. Preserve the distinction between local unsupported capabilities and remote rejection.
4. Continue dependency-ready tasks from the graph. Tasks 035 and 036 are integration/benchmark and combined release gates; neither has passed. Keep broader P1 residual work and ASVS-22/P3 outside this P2 feature.

## Verification caveats

These are historical reports from the source thread, not new results for this recovered branch:

- P0: 2,083 backend tests passed, 3 skipped; web build and 316 tests passed; benchmark 8/8.
- Bounded P1: 2,608 backend tests passed, 3 skipped; 45 native-browser tests passed; web build and 316 tests passed; benchmark 23/23.
- Last completed P2 combined selection before unfinished work: 295 passed; web build and 316 tests passed.
- An expanded TLS/network selection reported 112 passed and 5 failed. The source subagent reported reproducing those failures on original HEAD: four cookie-surface/derived-evidence failures and a migration-head expectation (`0024_greybox_exchange_identity` versus actual `0027_asvs_owner_evidence`). Triage them; do not silently suppress them or treat the release gate as green.
- A later combined backend run had no recorded final outcome. Its source-orb PID/log cannot establish a result in a new checkout.
- Live PostgreSQL, production deployment/migrations and real-model assessment quality were not verified. The latest recovered application code has not passed a full release gate.

Packaging verification is limited to capture fidelity, JSON/task-graph integrity, Bash/Python syntax, whitespace checks and credential-pattern review; it does not substitute for running the application or the release gates. No UI was changed during packaging, and no new rendered UI verification is claimed.

All 85 recovered files matched the saved capture byte-for-byte; recovered Python files parsed, Bash syntax and helper help passed, and the 36-task dependency graph was acyclic with exactly three completed tasks. No recognized private-key/API-token patterns were found in staged files. `git diff --cached --check` reported three preserved upstream whitespace issues: trailing spaces in the original Ralph reference and final blank lines in the pinned ASVS CSV/license. These were left untouched to preserve the recovered and third-party contents. Application tests were not rerun during packaging.

Additional backlog context: [Vigilo ASVS gaps](https://ampcode.com/artifacts/vigilo-asvs-gaps-025b8694-5a0f-4dd5-b401-d5b331cfbfae). Its live content may have changed; the branch's exported task graph is the portable P2 acceptance record.
