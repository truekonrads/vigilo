import { ApiError, getToken, request, setToken } from "../../api/client";

export const STATES = ["not_tested", "blocked", "inconclusive", "pass", "fail", "not_applicable"] as const;
export type State = typeof STATES[number];
export type Mode = "whitebox" | "greybox";
export interface Snapshot {
  id: string; standard_version: string; selected_level: number; created_at: string;
  target_build: { status: string; value?: { commit_sha?: string }; reason?: string };
  [key: string]: unknown;
}
export interface EvidenceRef { assessment_id: string; kind: string; id: string; sha256: string }
export interface Inspection extends EvidenceRef { content: unknown }
export interface Result {
  id: string; kind: "proposal" | "determination"; revision: number; state: State;
  actor_id: string; created_at: string; rationale: string;
  evidence_refs: EvidenceRef[]; subresults: unknown[]; review_context?: unknown;
}
export interface Requirement {
  requirement_id: string; text: string; minimum_level: number; state: State;
  accepted_state: State; stale: boolean; stale_reasons: string[]; applicability: string;
  revision: number; history: Result[]; method_support: { support: string; [key: string]: unknown };
}
export interface OwnerEvent {
  id: string; requirement_id: string; event: "submission" | "review"; stream_id: string;
  revision: number; actor_id: string; created_at: string;
  payload: { sha256?: string; coverage?: string; evidence_kind?: string; [key: string]: unknown };
}
export interface Assessment {
  assessment: Snapshot; requirements: Requirement[]; selected_count: number;
  totals: Record<State, number>; stale_count: number; context_stale: boolean;
  snapshot_sha256: string; scan_completion: { status: string }; provenance: unknown;
  owner_evidence_history: OwnerEvent[];
  permissions: Record<"read" | "propose" | "submit_evidence" | "determine" | "review_evidence" | "export", boolean>;
}
export interface Candidates {
  items: { kind: string; id: string; url?: string; method?: string; identity?: string; eligible?: boolean }[];
  next_after: number | null;
}
const root = "/asvs/assessments/";
const part = encodeURIComponent;
export const assessmentPath = (id: string) => root + part(id);
export const requirementPath = (id: string, req: string) => `${assessmentPath(id)}/requirements/${part(req)}`;
export const asvsApi = {
  list: (mode: Mode, run: string) => request<Snapshot[]>(`/asvs/runs/${mode}/${part(run)}/assessments`),
  create: (mode: Mode, run: string, body: unknown) => request<Snapshot>(`/asvs/runs/${mode}/${part(run)}/assessments`, { method: "POST", body: JSON.stringify(body) }),
  read: (id: string) => request<Assessment>(assessmentPath(id)),
  candidates: (id: string, after = 0) => request<Candidates>(`${assessmentPath(id)}/candidates?after=${after}`),
  inspect: (id: string, kind: string, ref: string) => request<Inspection>(`${assessmentPath(id)}/evidence/${part(kind)}/${part(ref)}`),
  write: (path: string, body: unknown) => request<unknown>(path, { method: "POST", body: JSON.stringify(body) }),
  async download(id: string, format: "json" | "csv" | "md") {
    const token = getToken();
    const response = await fetch(`/api${assessmentPath(id)}/export/${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {}, cache: "no-store",
    });
    if (!response.ok) {
      if (response.status === 401) setToken(null);
      const body = await response.json().catch(() => null);
      throw new ApiError(response.status, body?.detail || `Export failed (HTTP ${response.status})`);
    }
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = url; link.download = `asvs-${id}.${format}`;
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};

export function revision(row: Requirement, kind: Result["kind"]) {
  return Math.max(0, ...row.history.filter(r => r.kind === kind).map(r => r.revision));
}
export function filterRequirements(rows: Requirement[], search: string, state: string, support: string, stale: boolean) {
  const query = search.toLowerCase();
  return rows.filter(r => (!query || `${r.requirement_id} ${r.text}`.toLowerCase().includes(query)) &&
    (!state || r.state === state) && (!support || r.method_support.support === support) && (!stale || r.stale));
}
