import { Clock, FileCode2, Fingerprint, Wrench, X } from "lucide-react";
import type { Finding } from "../types";

interface FindingDrawerProps {
  finding: Finding | null;
  onClose: () => void;
}

export function FindingDrawer({ finding, onClose }: FindingDrawerProps) {
  if (!finding) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/75 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Finding details"
        className="flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-slate-800 p-5">
          <div>
            <div className="flex items-center gap-2">
              <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-xs text-sky-300">
                {finding.tool}
              </span>
              <span className="rounded-md bg-slate-800 px-2 py-0.5 text-xs font-semibold text-slate-200">
                {finding.severity}
              </span>
              <span
                className={
                  finding.status === "OPEN"
                    ? "rounded-md bg-rose-500/15 px-2 py-0.5 text-xs font-semibold text-rose-300"
                    : "rounded-md bg-emerald-500/15 px-2 py-0.5 text-xs font-semibold text-emerald-300"
                }
              >
                {finding.status}
              </span>
            </div>
            <h3 className="mt-2 text-lg font-semibold text-slate-100">{finding.title}</h3>
            <p className="mt-0.5 font-mono text-xs text-slate-400">{finding.rule_id}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close finding drawer"
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto p-5 text-sm">
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-400">
              <Wrench className="h-3.5 w-3.5" />
              Remediation Guidance
            </div>
            <p className="mt-2 leading-relaxed text-slate-200">
              {finding.remediation || "No remediation guidance provided by scanner."}
            </p>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <div className="flex items-center gap-1.5 text-xs text-slate-400">
                <FileCode2 className="h-3.5 w-3.5" />
                File Path / Target
              </div>
              <p className="mt-1 break-all font-mono text-xs text-slate-200">
                {finding.file_path}
                {finding.line_number !== null ? `:${finding.line_number}` : ""}
              </p>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <div className="flex items-center gap-1.5 text-xs text-slate-400">
                <Fingerprint className="h-3.5 w-3.5" />
                Fingerprint (SHA-256)
              </div>
              <p className="mt-1 break-all font-mono text-[11px] text-slate-300">
                {finding.fingerprint}
              </p>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
              <Clock className="h-3.5 w-3.5" />
              Lifecycle Timestamps
            </div>
            <dl className="mt-2 grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
              <div>
                <dt className="text-slate-500">First Seen</dt>
                <dd className="mt-0.5 text-slate-200">
                  {new Date(finding.first_seen_at).toLocaleString()}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Last Seen</dt>
                <dd className="mt-0.5 text-slate-200">
                  {new Date(finding.last_seen_at).toLocaleString()}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Resolved At</dt>
                <dd className="mt-0.5 text-slate-200">
                  {finding.resolved_at ? new Date(finding.resolved_at).toLocaleString() : "—"}
                </dd>
              </div>
            </dl>
          </div>

          <div>
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Raw Scanner Metadata (JSONB)
            </h4>
            <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs text-slate-300">
              {JSON.stringify(finding.raw_metadata, null, 2)}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
