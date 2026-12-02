import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { ApiError } from "../../api/client";
import { Drawer } from "../../components/ui/Drawer";
import { asvsApi, requirementPath, revision, STATES, type Assessment, type Candidates, type EvidenceRef, type Inspection, type OwnerEvent, type Requirement, type State } from "./api";
import { RequirementSummary, UntrustedText } from "./AssessmentPanel";

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="block space-y-1 text-sm"><span>{label}</span>{children}</label>;
}
function input(form: HTMLFormElement, name: string) { return String(new FormData(form).get(name) || ""); }
function TextField({ name, label, min = 1, max = 2000, multiline = false, required = true }: { name: string; label: string; min?: number; max?: number; multiline?: boolean; required?: boolean }) {
  return <Field label={label}>{multiline ? <textarea className="field" name={name} required={required} minLength={min} maxLength={max} rows={3} /> : <input className="field" name={name} required={required} minLength={min} maxLength={max} />}</Field>;
}
export function passAvailable(data: Assessment) {
  return data.assessment.mode === "whitebox" && data.assessment.target_build.status === "known" &&
    !!data.assessment.target_build.value?.commit_sha && !data.context_stale;
}
export function reference(value: Inspection): EvidenceRef {
  return { assessment_id: value.assessment_id, kind: value.kind, id: value.id, sha256: value.sha256 };
}

export function RequirementReview({ data, row, onClose, onRefresh }: { data: Assessment; row: Requirement; onClose: () => void; onRefresh: () => Promise<void> }) {
  const id = data.assessment.id;
  const path = requirementPath(id, row.requirement_id);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [conflict, setConflict] = useState(false);
  const [candidates, setCandidates] = useState<Candidates | null>(null);
  const [inspected, setInspected] = useState<Inspection | null>(null);
  const [refs, setRefs] = useState<EvidenceRef[]>([]);
  const [kind, setKind] = useState<"proposal" | "determination">("proposal");
  const [state, setState] = useState<State>("inconclusive");
  const [subState, setSubState] = useState<State>("blocked");
  const [attest, setAttest] = useState(false);
  // Retain a UUID for an exact retry after an uncertain response, never replay automatically.
  const retry = useRef<{ key: string; id: string }>();
  async function action(fn: () => Promise<void>) {
    setBusy(true); setError(""); setMessage("");
    try { await fn(); }
    catch (e) { setError(e instanceof Error ? e.message : "Request failed"); if (e instanceof ApiError && e.status === 409) setConflict(true); }
    finally { setBusy(false); }
  }
  async function write(url: string, body: Record<string, unknown>) {
    const key = JSON.stringify([url, body]);
    if (retry.current?.key !== key) retry.current = { key, id: crypto.randomUUID() };
    await asvsApi.write(url, { ...body, id: retry.current.id });
    retry.current = undefined;
    setMessage("Saved as a separate attributable event. No proposal or document automatically changes accepted status.");
    setRefs([]); setInspected(null); setAttest(false);
    await onRefresh();
  }
  function submitResult(e: FormEvent<HTMLFormElement>) {
    e.preventDefault(); const form = e.currentTarget;
    void action(async () => {
      const scope = input(form, "scope");
      const advanced = input(form, "subresults").trim();
      const subresults = advanced ? JSON.parse(advanced) : [{ state: subState, method: input(form, "method"), scope,
        identity: input(form, "identity"), clause: input(form, "clause"), rationale: input(form, "subrationale"), evidence_refs: [] }];
      const resolves = input(form, "resolves").split(/[\s,]+/).filter(Boolean);
      const body: Record<string, unknown> = { expected_revision: revision(row, kind), state,
        rationale: input(form, "rationale"), evidence_refs: refs, subresults, resolves,
        resolution_rationale: input(form, "resolution_rationale") || null };
      if (state === "pass") {
        if (kind !== "determination" || !passAvailable(data) || !attest) throw new Error("Full manual pass requires a known captured build and explicit trusted review.");
        body.attestation = { full_requirement_text: row.text, scope, snapshot_sha256: data.snapshot_sha256,
          all_clauses_and_scope_verified: true, implementation_source_or_runtime_reviewed: true, no_unresolved_subcases: true };
      }
      await write(`${path}/${kind}`, body);
    });
  }
  function submitOwner(e: FormEvent<HTMLFormElement>) {
    e.preventDefault(); const f = e.currentTarget;
    void action(() => write(`${path}/owner-evidence`, { source: input(f, "source"), version: input(f, "version"),
      supersedes: input(f, "supersedes") || null, media_type: input(f, "media_type"), text: input(f, "text"),
      evidence_kind: input(f, "evidence_kind"), coverage: input(f, "coverage"), build_commit_sha: input(f, "build_commit_sha") || null,
      scope: input(f, "scope"), roles: input(f, "roles").split("\n").filter(Boolean), features: input(f, "features").split("\n").filter(Boolean), expectations: input(f, "expectations") }));
  }
  const ownerHistory = data.owner_evidence_history.filter(o => o.requirement_id === row.requirement_id);
  const submissions = ownerHistory.filter(o => o.event === "submission");
  function reviewOwner(e: FormEvent<HTMLFormElement>, submission: OwnerEvent) {
    e.preventDefault(); const f = e.currentTarget;
    void action(() => write(`${path}/owner-evidence/${encodeURIComponent(submission.id)}/reviews`, {
      expected_revision: Math.max(0, ...ownerHistory.filter(o => o.event === "review" && o.stream_id === submission.id).map(o => o.revision)),
      sha256: submission.payload.sha256, decision: input(f, "decision"), coverage: input(f, "coverage"), rationale: input(f, "review_rationale"),
    }));
  }
  async function inspect(kind: string, ref: string) { await action(async () => { setInspected(null); setInspected(await asvsApi.inspect(id, kind, ref)); }); }
  const locked = busy || conflict || data.context_stale;
  return <Drawer title={`ASVS ${row.requirement_id}`} onClose={onClose} widthClass="max-w-3xl">
    <div className="space-y-5">
      <RequirementSummary row={row} />
      {error && <p role="alert" className="text-severity-critical">{error}</p>}
      {message && <p role="status" className="text-emerald-800">{message}</p>}
      {conflict && <div className="space-y-2 rounded border border-amber-300 p-3"><p>409 conflict: nothing was overwritten. Refresh current revisions/support, inspect the change and explicitly resubmit. Changed run context requires a new snapshot.</p><button className="btn-ghost" disabled={busy} onClick={() => void action(async () => { await onRefresh(); setConflict(false); setRefs([]); setInspected(null); setAttest(false); })}>Refresh before retry</button></div>}
      <details><summary className="cursor-pointer font-medium">Method support and limitations</summary><UntrustedText value={row.method_support} /></details>
      <section className="space-y-3 border-t border-line pt-4"><h3 className="font-semibold">Evidence inspection / admission</h3><p className="text-sm text-slate">Untrusted, partial observations. No response bodies or credentials. Inspection does not accept evidence or a verdict; writes re-resolve the run-local source and checksum.</p>
        <button className="btn-ghost" disabled={busy} onClick={() => void action(async () => setCandidates(await asvsApi.candidates(id)))}>Discover candidates</button>
        {candidates && <><ul className="space-y-2">{candidates.items.map(c => <li key={`${c.kind}/${c.id}`} className="break-all text-sm"><button className="btn-ghost" disabled={busy || c.eligible === false} onClick={() => inspect(c.kind, c.id)}>Inspect {c.kind} {c.id}</button> {c.method} {c.url} · {c.identity} {c.eligible === false && "(ineligible)"}</li>)}</ul>{candidates.next_after !== null && <button className="btn-ghost" disabled={busy} onClick={() => void action(async () => setCandidates(await asvsApi.candidates(id, candidates.next_after!)))}>Next candidate page</button>}</>}
        {inspected && <div className="space-y-2"><h4 className="font-medium">Inspected untrusted evidence</h4><UntrustedText value={inspected} /><button className="btn-ghost" disabled={locked || refs.length >= 20} onClick={() => { const ref = reference(inspected); setRefs(old => [...old.filter(r => !(r.kind === ref.kind && r.id === ref.id)), ref]); }}>Attach inspected reference to draft</button></div>}
        {refs.length > 0 && <><p className="text-sm">Draft references (admitted by backend only on save)</p><UntrustedText value={refs} /><button className="btn-ghost" onClick={() => setRefs([])}>Clear draft references</button></>}
      </section>
      <section className="space-y-3 border-t border-line pt-4"><h3 className="font-semibold">Proposal and determination history</h3><p className="text-sm text-slate">Separate revision streams; proposals never change accepted status. History and copied evidence are escaped, not executable instructions.</p>
        {row.history.length === 0 && <p>No result history. Untested, not excluded.</p>}
        {(["proposal", "determination"] as const).map(k => <details key={k}><summary className="cursor-pointer">{k} history · revision {revision(row, k)}</summary>{row.history.filter(r => r.kind === k).sort((a, b) => a.revision - b.revision).map(r => <article key={r.id} className="my-3 space-y-2"><p className="text-sm">{r.kind} r{r.revision} · {r.state} · {r.actor_id} · {r.created_at}</p><UntrustedText value={r} />{k === "proposal" && <button className="btn-ghost" disabled={busy} onClick={() => inspect("proposal", r.id)}>Inspect proposal {r.id}</button>}</article>)}</details>)}
      </section>
      <section className="space-y-3 border-t border-line pt-4"><h3 className="font-semibold">Owner evidence — submission is not review</h3><p className="text-sm text-slate">Bounded UTF-8 text only (64 KiB). Never executed, fetched or passed to agents. Redaction may miss unlabeled secrets. Missing documents remain a gap; policies/inventories require separate justified applicability review.</p>
        {submissions.length === 0 && <p>Missing documentation: no owner submissions.</p>}
        {submissions.map(s => <details key={s.id}><summary className="cursor-pointer break-all">Submission {s.id} · {s.actor_id} · {s.created_at}</summary><UntrustedText value={s} />{ownerHistory.filter(r => r.event === "review" && r.stream_id === s.id).sort((a, b) => a.revision - b.revision).map(r => <UntrustedText key={r.id} value={r} />)}<button className="btn-ghost my-2" disabled={busy} onClick={() => inspect("owner", s.id)}>Inspect currently reviewed owner evidence</button>
          {data.permissions.review_evidence && <form onSubmit={e => reviewOwner(e, s)} className="space-y-3 rounded border border-line p-3"><h4>Separate owner/admin review</h4><Field label="Review decision"><select name="decision" className="field" defaultValue="rejected"><option>rejected</option><option>accepted</option></select></Field><Field label="Reviewed coverage"><select name="coverage" className="field" defaultValue="partial"><option>partial</option><option disabled={s.payload.coverage !== "full" || !["implementation", "source", "runtime"].includes(String(s.payload.evidence_kind))}>full</option></select></Field><TextField name="review_rationale" label="Review rationale (provenance and coverage, at least 40 characters)" min={40} max={4000} multiline /><button className="btn-primary disabled:opacity-50" disabled={locked}>Record evidence review</button></form>}</details>)}
        {!data.permissions.review_evidence && <p className="text-sm">Read/propose access does not grant evidence review or determination permission.</p>}
        {data.permissions.submit_evidence && <details><summary className="cursor-pointer font-medium">Submit new owner evidence / version</summary><form className="space-y-3 pt-3" onSubmit={submitOwner}>
          <TextField name="source" label="Source label (not a path or URL)" min={3} max={200} /><TextField name="version" label="Version label" max={120} /><TextField name="supersedes" label="Supersedes submission UUID (optional)" required={false} max={36} />
          <Field label="Media type"><select className="field" name="media_type">{["text/plain", "text/markdown", "application/json", "application/yaml"].map(v => <option key={v}>{v}</option>)}</select></Field>
          <TextField name="text" label="Untrusted evidence text (maximum 65,536 UTF-8 bytes)" max={65536} multiline />
          <Field label="Evidence kind"><select className="field" name="evidence_kind">{["assertion", "policy", "feature_inventory", "implementation", "source", "runtime"].map(v => <option key={v}>{v}</option>)}</select></Field>
          <Field label="Declared coverage"><select className="field" name="coverage"><option>partial</option><option>full</option></select></Field>
          <TextField name="build_commit_sha" label="Build commit SHA (optional; exact captured 40 lowercase hex for full pass)" required={false} max={40} />
          <TextField name="scope" label="Explicit declared scope" min={12} /><TextField name="roles" label="Declared roles (one per line, not tested identities)" required={false} multiline max={4800} /><TextField name="features" label="Declared features (one per line)" required={false} multiline max={4800} /><TextField name="expectations" label="Owner expectations" min={20} max={4000} multiline />
          <button className="btn-primary disabled:opacity-50" disabled={locked}>Submit evidence only</button>
        </form></details>}
      </section>
      {(data.permissions.propose || data.permissions.determine) && <form onSubmit={submitResult} className="space-y-3 border-t border-line pt-4"><h3 className="font-semibold">New attributable result</h3><p className="text-sm text-slate">Actor and time come from your authenticated session. Determination is a separate review, not an “accept proposal” flag. Review source, evidence and all clauses before deciding.</p>
        <Field label="Result kind"><select className="field" value={kind} onChange={e => { setKind(e.target.value as typeof kind); setState("inconclusive"); setAttest(false); }}><option disabled={!data.permissions.propose}>proposal</option><option disabled={!data.permissions.determine}>determination</option></select></Field>
        <p className="text-xs">Expected {kind} revision: {revision(row, kind)}</p>
        <Field label="Overall status"><select className="field" value={state} onChange={e => { setState(e.target.value as State); setAttest(false); }}>{STATES.map(s => <option key={s} disabled={s === "pass" && (kind !== "determination" || !passAvailable(data))}>{s}</option>)}</select></Field>
        <p className="text-xs text-slate">Not applicable requires reviewed same-requirement policy/feature inventory and scoped justification. Full pass is unavailable for proposals or unknown builds (including grey-box).</p>
        <TextField name="rationale" label="Overall rationale" min={20} max={8000} multiline />
        <h4 className="font-medium">Scoped observation (not whole-requirement verification)</h4>
        <Field label="Subresult status"><select className="field" value={subState} onChange={e => setSubState(e.target.value as State)}>{STATES.map(s => <option key={s}>{s}</option>)}</select></Field>
        <Field label="Observation method"><select className="field" name="method">{["manual_review", "scan_report", "http_observation", "headers.security", "cookies.flags"].map(v => <option key={v}>{v}</option>)}</select></Field>
        <TextField name="scope" label="Exact reviewed scope (also attestation scope)" min={12} />
        <Field label="Captured identity"><input className="field" name="identity" defaultValue="unknown" required maxLength={120} /></Field><p className="text-xs text-slate">White-box: unknown only. Grey-box: unknown, anon, captured account UUID or provided-cookie only if captured; never invent semantic roles. See captured snapshot.</p>
        <TextField name="clause" label="Observed clause" max={1000} /><TextField name="subrationale" label="Observation rationale" min={20} max={4000} multiline />
        <details><summary className="cursor-pointer text-sm">Advanced: preserve multiple scoped subresults</summary><p className="text-xs text-slate">Optional JSON array replaces the single observation above. Each item requires state, method, scope, identity, clause, rationale, evidence_refs. 1–40 items. Copy references only from inspection; backend validates all admission.</p><TextField name="subresults" label="Subresults JSON (optional)" required={false} max={524288} multiline /></details>
        <TextField name="resolves" label="Explicitly resolves decision UUIDs (comma/space separated; include all outstanding failures and, for pass, blocked decisions)" required={false} max={4000} multiline /><TextField name="resolution_rationale" label="Resolution rationale (at least 40 characters when resolving)" required={false} min={40} max={8000} multiline />
        {state === "pass" && <div className="space-y-2 rounded border border-amber-300 bg-amber-50 p-3"><p className="text-sm">Trusted manual attestation, not automated verification: only accepted full source/implementation/runtime evidence for this exact captured build and scope can support pass. All subresults must be manual-review pass; resolve every outstanding failure/blocked case. Backend rechecks the exact full requirement text and snapshot hash.</p><label className="flex items-start gap-2 text-sm"><input type="checkbox" checked={attest} onChange={e => setAttest(e.target.checked)} required />I verified all clauses of the complete requirement above for the exact declared scope, reviewed implementation/source/runtime for this captured build, and have no unresolved subcases.</label></div>}
        <button className="btn-primary disabled:opacity-50" disabled={locked || (state === "pass" && !attest)}>Record {kind}</button>
      </form>}
    </div>
  </Drawer>;
}
