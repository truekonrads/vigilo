import { useEffect, useRef, useState } from "react";
import { ApiError } from "../../api/client";
import { Badge, type BadgeTone } from "../../components/ui/Badge";
import { asvsApi, filterRequirements, STATES, type Assessment, type Mode, type Requirement, type Snapshot, type State } from "./api";
import { RequirementReview } from "./RequirementReview";

export function StateBadge({ state }: { state: State }) {
  const tones: Partial<Record<State, BadgeTone>> = { pass: "success", fail: "danger", blocked: "warning", inconclusive: "warning", not_applicable: "accent" };
  return <Badge tone={tones[state]}>{state.replace(/_/g, " ")}</Badge>;
}
export function UntrustedText({ value }: { value: unknown }) {
  return <pre className="mono max-h-96 overflow-auto whitespace-pre-wrap break-all rounded border border-line bg-canvas p-3 text-xs">{typeof value === "string" ? value : JSON.stringify(value, null, 2)}</pre>;
}
export function RequirementSummary({ row }: { row: Requirement }) {
  return <>
    <div className="flex flex-wrap items-center gap-2"><strong className="mono">{row.requirement_id}</strong><span>L{row.minimum_level}</span><StateBadge state={row.state} /><Badge>{row.method_support.support}</Badge></div>
    <p className="whitespace-pre-wrap leading-relaxed">{row.text}</p>
    <p className="text-xs text-slate">Current: {row.state} · Accepted: {row.accepted_state} · Applicability: {row.applicability} · Determination revision {row.revision}</p>
    {row.stale && <div className="rounded border border-amber-300 bg-amber-50 p-2 text-sm" role="note"><strong>Stale support — historical acceptance is not current verification.</strong><ul>{row.stale_reasons.map(s => <li key={s}>{s}</li>)}</ul></div>}
  </>;
}

export function AssessmentPanel({ mode, runId }: { mode: Mode; runId: string }) {
  // No default/latest selection and no write on mount. Every retest is explicit.
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [selected, setSelected] = useState("");
  const [data, setData] = useState<Assessment | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [level, setLevel] = useState(2);
  const [search, setSearch] = useState("");
  const [state, setState] = useState("");
  const [support, setSupport] = useState("");
  const [staleOnly, setStaleOnly] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);
  const creation = useRef<{ level: number; id: string }>();
  useEffect(() => {
    let alive = true;
    setLoading(true); setError(""); setSnapshots([]); setSelected(""); setData(null); setOpen(null);
    asvsApi.list(mode, runId).then(rows => { if (alive) setSnapshots(rows); })
      .catch(e => { if (alive) setError(e.message); }).finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [mode, runId, nonce]);
  useEffect(() => {
    let alive = true;
    setData(null); setOpen(null);
    if (!selected) return;
    setLoading(true); setError("");
    asvsApi.read(selected).then(value => { if (alive) setData(value); })
      .catch(e => { if (alive) setError(e.message); }).finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [selected]);
  async function refresh() {
    if (!selected) { setNonce(n => n + 1); return; }
    setBusy(true); setError("");
    try { setData(await asvsApi.read(selected)); }
    catch (e) { setData(null); setError(e instanceof Error ? e.message : "Refresh failed"); }
    finally { setBusy(false); }
  }
  async function create() {
    setBusy(true); setError("");
    if (!creation.current || creation.current.level !== level) creation.current = { level, id: crypto.randomUUID() };
    try {
      const row = await asvsApi.create(mode, runId, { id: creation.current.id, standard_version: "5.0.0", selected_level: level });
      setSnapshots(rows => [...rows.filter(r => r.id !== row.id), row]); setSelected(row.id);
      creation.current = undefined;
    } catch (e) { setError(e instanceof ApiError && e.status === 409 ? `${e.message}. Refresh before retrying.` : e instanceof Error ? e.message : "Creation failed"); }
    finally { setBusy(false); }
  }
  async function download(format: "json" | "csv" | "md") {
    setBusy(true); setError("");
    try { await asvsApi.download(selected, format); }
    catch (e) { setError(e instanceof Error ? e.message : "Download failed"); }
    finally { setBusy(false); }
  }
  const rows = data ? filterRequirements(data.requirements, search, state, support, staleOnly) : [];
  const active = data?.requirements.find(r => r.requirement_id === open);
  return <section className="card my-6 space-y-4 p-4 sm:p-6" aria-label="ASVS assessment">
    <header><h2 className="text-xl font-semibold">ASVS assessment <Badge>Opt-in</Badge></h2><p className="mt-1 text-sm text-slate">Evidence matrix, not certification. Scan completion is independent of ASVS coverage. Findings and method mappings are candidates, never automatic verdicts.</p></header>
    <div className="flex flex-wrap items-end gap-3">
      <label className="min-w-0 flex-1 text-sm">Snapshot (no implicit latest)<select className="field" value={selected} disabled={busy || loading} onChange={e => setSelected(e.target.value)}><option value="">Select a snapshot</option>{snapshots.map(s => <option key={s.id} value={s.id}>L{s.selected_level} · {s.created_at} · {s.id}</option>)}</select></label>
      <label className="text-sm">New cumulative level<select className="field" value={level} onChange={e => setLevel(Number(e.target.value))}>{[1, 2, 3].map(n => <option key={n} value={n}>L{n}</option>)}</select></label>
      <button className="btn-primary disabled:opacity-50" disabled={busy || loading || (data !== null && !data.permissions.determine)} onClick={create}>Create fresh assessment</button>
      <button className="btn-ghost" disabled={busy || loading} onClick={refresh}>Refresh</button>
    </div>
    <p className="text-xs text-slate">Creation/retest requires run owner/admin. Captures this run only; never merges builds or refreshes an old snapshot.</p>
    {error && <p role="alert" className="text-sm text-severity-critical">{error}</p>}
    {loading && <p role="status">Loading ASVS…</p>}
    {!loading && snapshots.length === 0 && !error && <p>No assessments. Legacy scan results are unchanged; opt in explicitly to start a matrix.</p>}
    {data && <>
      <div className="flex flex-wrap items-center gap-2"><strong>Scan: {data.scan_completion.status}</strong><span className="text-sm">· {data.selected_count} selected requirements · {data.stale_count} stale (overlapping diagnostic)</span>{STATES.map(s => <span key={s} className="inline-flex items-center gap-1"><StateBadge state={s} /><span className="mono text-sm">{data.totals[s]}</span></span>)}</div>
      {data.context_stale && <p role="alert" className="rounded border border-amber-300 bg-amber-50 p-3">Run context changed. Historical snapshot only; create a fresh assessment before admitting new evidence.</p>}
      <details><summary className="cursor-pointer text-sm font-medium">Captured snapshot, standard provenance and licensing</summary><UntrustedText value={{ ...data.assessment, snapshot_sha256: data.snapshot_sha256, provenance: data.provenance }} /></details>
      {data.permissions.export && <div className="flex flex-wrap gap-2">{(["json", "csv", "md"] as const).map(f => <button key={f} className="btn-ghost" disabled={busy} onClick={() => download(f)}>Export {f.toUpperCase()}</button>)}</div>}
      <div className="grid gap-3 sm:grid-cols-4">
        <label className="text-sm">Search ID or full text<input className="field" value={search} onChange={e => setSearch(e.target.value)} /></label>
        <label className="text-sm">Current status<select className="field" value={state} onChange={e => setState(e.target.value)}><option value="">All six statuses</option>{STATES.map(s => <option key={s}>{s}</option>)}</select></label>
        <label className="text-sm">Method support<select className="field" value={support} onChange={e => setSupport(e.target.value)}><option value="">All support</option><option>partial</option><option>unsupported</option></select></label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={staleOnly} onChange={e => setStaleOnly(e.target.checked)} />Stale support only</label>
      </div>
      <p className="text-sm" role="status">Showing {rows.length} of {data.selected_count}; excluded and unresolved requirements remain in the matrix.</p>
      <div className="max-h-[36rem] overflow-auto rounded border border-line"><table className="w-full text-left text-sm"><thead className="sticky top-0 bg-canvas"><tr><th className="p-3">Requirement / full text</th><th className="p-3">Current / accepted</th><th className="p-3">Support / applicability</th><th className="p-3">Review</th></tr></thead><tbody>{rows.map(r => <tr key={r.requirement_id} className="border-t border-line align-top hover:bg-canvas"><td className="min-w-64 p-3"><strong className="mono">{r.requirement_id} · L{r.minimum_level}</strong><p className="mt-1 whitespace-pre-wrap">{r.text}</p></td><td className="space-y-1 p-3"><StateBadge state={r.state} /><p className="text-xs">Accepted: {r.accepted_state}</p>{r.stale && <Badge tone="warning">Stale support</Badge>}</td><td className="p-3">{r.method_support.support}<p className="text-xs">{r.applicability}</p></td><td className="p-3"><button className="btn-ghost" onClick={() => setOpen(r.requirement_id)}>Inspect {r.requirement_id}</button></td></tr>)}</tbody></table></div>
      {rows.length === 0 && <p>No requirements match. Clear filters to see all selected requirements.</p>}
      {active && <RequirementReview key={`${selected}/${active.requirement_id}`} data={data} row={active} onClose={() => setOpen(null)} onRefresh={refresh} />}
    </>}
  </section>;
}
