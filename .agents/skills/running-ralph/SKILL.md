---
name: running-ralph
description: Runs Vigilo's Ralph task workflow and recovers its ASVS backlog. Use when asked to set up Ralph, run the loop, or resume the ASVS implementation.
---

# Running Ralph in Vigilo

Read `scripts/ralph/HANDOFF.md` before resuming ASVS work. The current checkpoint is intentionally unfinished; loading this skill does not authorize restarting development. Resume only when the user requests it.

The bundled task helper is `.agents/skills/running-ralph/scripts/ralph-tasks`. Run it with Bash from the repository root. Set `TMPDIR` to an existing scratch directory under `.amp/in/orb-backup/` so temporary task-store files stay in the orb's preserved scratch area.

Read `reference/ralph-tasks.md` for the helper's commands and hidden Git ref format. Read `reference/upstream-skill.md` for the original planning and loop workflow. Those references are preserved upstream instructions, not repository-specific commands: their `amp skill info ralph` lookup refers to the original name. Use this bundled helper instead. This repository has no supplied `ralph.sh`, `ralph.ts`, or `handoff` tool; use the current agent's supported bounded delegation tools when needed.

Task state normally lives in `refs/ralph/*`, which a normal branch clone does not fetch. This checkpoint includes a portable task export in `scripts/ralph/state/p2-task-graph.json`. Check for existing feature refs before initializing any state. If absent, reconstruct the feature from the export using `init-feature`, `add-task`, and `update-task`, preserving dependency mappings and completion states. Feature IDs change when initialized again; update `scripts/ralph/parent-task-id.txt` to the new ID and record its relationship to the saved ID. Keep the exported state synchronized after verified iterations so future clones do not depend on hidden refs alone.

When implementation is authorized, pick a ready leaf task, satisfy its public contract and verification requirements, append results and limitations to `scripts/ralph/progress.txt`, and only then mark verified work complete. Do not turn partial observations, owner declarations, or clean probes into whole-requirement ASVS passes. Preserve the scope, permission, evidence and local-fixture boundaries in the feature export.

Use the provisioned `.venv/bin/python` for backend checks when available. The broad gate is `.venv/bin/python -m pytest tests -m 'not slow' -q --tb=short`; run affected native-browser tests explicitly with `-o addopts=''`. In `web/`, use `npm run build` (includes TypeScript checking) and `npm test`. These replace upstream examples using a root `npm run typecheck`.
