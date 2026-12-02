import { useEffect, useId, useRef, type KeyboardEvent } from "react";
import { formatDuration } from "./format";
import type { LoginValidationEvent, LoginValidationResponse } from "./types";

export function LoginValidationDialog({
  targetName, steps, busy, error, result, onClose,
}: {
  targetName: string;
  steps: Extract<LoginValidationEvent, { kind: "progress" }>[];
  busy: boolean;
  error: string | null;
  result: LoginValidationResponse | null;
  onClose: () => void;
}) {
  const id = useId();
  const panel = useRef<HTMLDivElement>(null);
  const closeButton = useRef<HTMLButtonElement>(null);
  const logEnd = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    closeButton.current?.focus();
    return () => opener?.focus?.();
  }, []);

  useEffect(() => {
    logEnd.current?.scrollIntoView({ block: "nearest" });
  }, [steps.length]);

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Escape") {
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key !== "Tab" || !panel.current) return;
    const focusable = Array.from(panel.current.querySelectorAll<HTMLElement>(
      "button:not([disabled]), [href], input, select, textarea"));
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-ink/40 p-4"
      onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div ref={panel} role="dialog" aria-modal="true" aria-labelledby={`${id}-title`}
        aria-describedby={`${id}-description`} onKeyDown={onKeyDown}
        className="w-full max-w-lg rounded-lg border border-line bg-surface p-5 shadow-xl">
        <h2 id={`${id}-title`} className="font-display text-lg font-semibold">Validating login</h2>
        <p id={`${id}-description`} className="mt-1 text-sm text-slate">{targetName}</p>

        <div className="mt-4 max-h-56 overflow-y-auto rounded-md border border-line bg-surface-alt p-3 text-sm"
          role="log" aria-live="polite" aria-relevant="additions">
          {steps.length === 0 && <p className="text-slate">Connecting to the validation service…</p>}
          <ol className="space-y-2">
            {steps.map((step, index) => (
              <li key={index} className="flex gap-2">
                <span className="text-accent" aria-hidden="true">•</span>
                <span>{step.account ? `${step.account}: ` : ""}{step.message}</span>
              </li>
            ))}
          </ol>
          <div ref={logEnd} />
        </div>

        {busy && <p className="mt-3 text-sm text-slate" role="status">Checking login… this can take up to 45 seconds per account.</p>}
        {error && <p className="mt-3 text-sm text-severity-critical" role="alert">{error}</p>}
        {result && (
          <div className="mt-3 text-sm" role="status">
            <p className={result.ok ? "font-medium text-emerald-700" : "font-medium text-severity-critical"}>
              {result.ok ? "All selected accounts reached the application." : "Application access was not verified for every account."}
            </p>
            <ul className="mt-2 space-y-1">
              {result.accounts.map((account, index) => (
                <li key={`${account.label}-${index}`}>
                  {account.label}: {account.application_verified ? "Authenticated app access verified" :
                    account.success_url_reached ? "Successful login page reached" :
                    account.established ? "Session captured; application unverified" : "Session not established"}
                  {account.success_text_matched !== null &&
                    <span className="block text-xs text-slate">Expected text: {account.success_text_matched ? "matched" : "not found"}</span>}
                  <span className="block text-xs text-slate">{account.probe_detail || account.detail} · {account.requests} requests · {formatDuration(account.elapsed_ms / 1000)}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="mt-5 flex justify-end">
          <button ref={closeButton} type="button" className="btn-ghost" onClick={onClose}>
            {busy ? "Stop and close" : "Close"}
          </button>
        </div>
      </div>
    </div>
  );
}
