import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { AssessmentPanel, RequirementSummary, UntrustedText } from "./AssessmentPanel";
import { RequirementReview, passAvailable, reference } from "./RequirementReview";
import { asvsApi, filterRequirements, requirementPath, revision, STATES, type Assessment, type Requirement } from "./api";

vi.mock("../../components/ui/Drawer", () => ({ Drawer: ({ children }: { children: ReactNode }) => <div>{children}</div> }));
const row = (over: Partial<Requirement> = {}): Requirement => ({ requirement_id: "V3.4.1", text: "Full clauses <script>alert(1)</script> including stronger clauses", minimum_level: 2,
  state: "not_tested", accepted_state: "not_tested", stale: false, stale_reasons: [], applicability: "undetermined", revision: 0, history: [], method_support: { support: "unsupported", reason: "No automated verifier" }, ...over });
const assessment = (over: Partial<Assessment> = {}): Assessment => ({ assessment: { id: "assessment", mode: "whitebox", standard_version: "5.0.0", selected_level: 2, created_at: "2026-12-02", target_build: { status: "known", value: { commit_sha: "a".repeat(40) } } },
  requirements: [row()], selected_count: 1, totals: { not_tested: 1, blocked: 0, inconclusive: 0, pass: 0, fail: 0, not_applicable: 0 }, stale_count: 0, context_stale: false, snapshot_sha256: "b".repeat(64), provenance: {}, owner_evidence_history: [], scan_completion: { status: "succeeded" },
  permissions: { read: true, propose: true, submit_evidence: true, determine: true, review_evidence: true, export: true }, ...over });
afterEach(() => vi.unstubAllGlobals());

describe("ASVS full matrix and conservative review UI", () => {
  it("retains every state including exclusions, unsupported and untouched rows", () => {
    const rows = STATES.map(state => row({ state }));
    expect(filterRequirements(rows, "", "", "", false)).toHaveLength(6);
    for (const state of STATES) expect(filterRequirements(rows, "", state, "", false)).toEqual([row({ state })]);
  });
  it("combines full text, status, support and stale filters without replacing current state", () => {
    const stale = row({ state: "inconclusive", accepted_state: "pass", stale: true });
    expect(filterRequirements([row(), stale], "STRONGER", "inconclusive", "unsupported", true)).toEqual([stale]);
    expect(filterRequirements([stale], "", "pass", "", false)).toEqual([]);
    expect(filterRequirements([row()], "missing", "", "", false)).toEqual([]);
  });
  it.each(STATES)("renders %s with full text and no executable HTML", state => {
    const html = renderToStaticMarkup(<RequirementSummary row={row({ state, accepted_state: state })} />);
    expect(html).toContain("stronger clauses"); expect(html).toContain(state.replace(/_/g, " "));
    expect(html).not.toContain("<script>"); expect(html).toContain("&lt;script&gt;");
  });
  it("distinguishes stale accepted pass from current inconclusive and retains reasons", () => {
    const html = renderToStaticMarkup(<RequirementSummary row={row({ state: "inconclusive", accepted_state: "pass", stale: true, stale_reasons: ["Owner review revoked"] })} />);
    expect(html).toContain("Accepted: pass"); expect(html).toContain("Current: inconclusive"); expect(html).toContain("Owner review revoked");
  });
  it("escapes owner evidence, links and history as text", () => {
    const html = renderToStaticMarkup(<UntrustedText value={{ text: '<img src="https://attacker.test" onerror="alert(1)"> [execute](javascript:alert(1))' }} />);
    expect(html).not.toContain("<img"); expect(html).not.toContain("<a "); expect(html).toContain("&lt;img");
  });
  it("uses independent revision streams, not history arrival order", () => {
    const r = row({ history: [{ kind: "determination", revision: 2 }, { kind: "proposal", revision: 6 }, { kind: "determination", revision: 1 }] as Requirement["history"] });
    expect(revision(r, "proposal")).toBe(6); expect(revision(r, "determination")).toBe(2); expect(revision(row(), "proposal")).toBe(0);
  });
  it("never enables full pass for greybox, unknown builds or changed parent context", () => {
    const a = assessment(); expect(passAvailable(a)).toBe(true);
    expect(passAvailable({ ...a, context_stale: true })).toBe(false);
    expect(passAvailable({ ...a, assessment: { ...a.assessment, target_build: { status: "unknown" } } })).toBe(false);
    expect(passAvailable({ ...a, assessment: { ...a.assessment, mode: "greybox" } })).toBe(false);
  });
  it("starts with proposal/inconclusive and blocked observation; pass proposal disabled", () => {
    const html = renderToStaticMarkup(<RequirementReview data={assessment()} row={row()} onClose={() => {}} onRefresh={async () => {}} />);
    expect(html).toContain('<option selected="">proposal</option>'); expect(html).toContain('<option selected="">inconclusive</option>');
    expect(html).toContain('<option selected="">blocked</option>');
    expect(html).toContain('<option disabled="">pass</option>'); expect(html).toContain("Record proposal");
    expect(html).not.toContain("all_clauses_and_scope_verified");
  });
  it("reader can submit/propose but never sees evidence review or enabled determination", () => {
    const data = assessment(); data.permissions.determine = false; data.permissions.review_evidence = false;
    const html = renderToStaticMarkup(<RequirementReview data={data} row={row()} onClose={() => {}} onRefresh={async () => {}} />);
    expect(html).toContain('<option disabled="">determination</option>'); expect(html).not.toContain("Record evidence review");
    expect(html).toContain("Submit evidence only"); expect(html).toContain("Record proposal");
  });
  it("defaults separate evidence review to rejected/partial, never accepting owner classification", () => {
    const data = assessment({ owner_evidence_history: [{ id: "document", event: "submission", stream_id: "document", revision: 0,
      requirement_id: "V3.4.1", actor_id: "owner", created_at: "2026-12-02", payload: { coverage: "full", evidence_kind: "assertion" } }] });
    const html = renderToStaticMarkup(<RequirementReview data={data} row={row()} onClose={() => {}} onRefresh={async () => {}} />);
    expect(html).toContain('<option selected="">rejected</option>'); expect(html).toContain('<option selected="">partial</option>');
    expect(html).toContain('<option disabled="">full</option>'); expect(html).toContain("Record evidence review");
  });
  it("does not implicitly create or choose a latest snapshot", () => {
    const html = renderToStaticMarkup(<AssessmentPanel mode="greybox" runId="run" />);
    expect(html).toContain("no implicit latest"); expect(html).toContain("Scan completion is independent"); expect(html).toContain("Loading ASVS");
  });
  it("copies only the public inspected reference, not content/claimed coverage", () => {
    expect(reference({ assessment_id: "a", kind: "owner", id: "e", sha256: "c", content: { fake: "pass" } })).toEqual({ assessment_id: "a", kind: "owner", id: "e", sha256: "c" });
    expect(requirementPath("a", "V1/../../")).toBe("/asvs/assessments/a/requirements/V1%2F..%2F..%2F");
  });
  it("uses bearer authentication and clears expired credentials on export failure", async () => {
    const removeItem = vi.fn(); vi.stubGlobal("localStorage", { getItem: () => "fixture-token", removeItem });
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: "Session expired" }), { status: 401 })); vi.stubGlobal("fetch", fetch);
    await expect(asvsApi.download("a", "csv")).rejects.toThrow("Session expired");
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe("Bearer fixture-token"); expect(removeItem).toHaveBeenCalledWith("vigilo_token");
  });
});
