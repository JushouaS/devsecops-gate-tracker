import { Filter } from "lucide-react";
import type { Finding, FindingStatus, Severity, ToolName } from "../types";

interface FindingsTableProps {
  findings: Finding[];
  statusFilter: FindingStatus | "ALL";
  severityFilter: Severity | "ALL";
  toolFilter: ToolName | "ALL";
  onStatusChange: (value: FindingStatus | "ALL") => void;
  onSeverityChange: (value: Severity | "ALL") => void;
  onToolChange: (value: ToolName | "ALL") => void;
  onSelectFinding: (finding: Finding) => void;
}

const SEVERITY_STYLES: Record<Severity, string> = {
  CRITICAL: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  HIGH: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  MEDIUM: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  LOW: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  INFO: "border-slate-600/50 bg-slate-700/30 text-slate-300",
};

export function FindingsTable({
  findings,
  statusFilter,
  severityFilter,
  toolFilter,
  onStatusChange,
  onSeverityChange,
  onToolChange,
  onSelectFinding,
}: FindingsTableProps) {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/80 shadow-sm">
      <div className="flex flex-col gap-3 border-b border-slate-800 p-5 md:flex-row md:items-center md:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Security Findings</h2>
          <p className="text-xs text-slate-400">
            Click any finding row to inspect remediation guidance and raw scanner metadata
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Filter className="h-4 w-4 text-slate-500" />

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => onStatusChange(e.target.value as FindingStatus | "ALL")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="ALL">Status: ALL</option>
            <option value="OPEN">Status: OPEN</option>
            <option value="RESOLVED">Status: RESOLVED</option>
          </select>

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => onSeverityChange(e.target.value as Severity | "ALL")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="ALL">Severity: ALL</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>

          <select
            aria-label="Filter by tool"
            value={toolFilter}
            onChange={(e) => onToolChange(e.target.value as ToolName | "ALL")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="ALL">Tool: ALL</option>
            <option value="semgrep">semgrep</option>
            <option value="trivy">trivy</option>
            <option value="nuclei">nuclei</option>
          </select>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-5 py-3">Severity</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Tool</th>
              <th className="px-4 py-3">Title &amp; Rule</th>
              <th className="px-4 py-3">Location</th>
              <th className="px-5 py-3 text-right">Last Seen</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {findings.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-5 py-10 text-center text-sm text-slate-500">
                  No findings match the selected filters.
                </td>
              </tr>
            ) : (
              findings.map((finding) => (
                <tr
                  key={finding.id}
                  onClick={() => onSelectFinding(finding)}
                  className="cursor-pointer transition hover:bg-slate-800/60"
                >
                  <td className="whitespace-nowrap px-5 py-3.5">
                    <span
                      className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-semibold ${SEVERITY_STYLES[finding.severity]}`}
                    >
                      {finding.severity}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3.5">
                    <span
                      className={
                        finding.status === "OPEN"
                          ? "rounded-md bg-rose-500/10 px-2 py-0.5 text-xs font-medium text-rose-300"
                          : "rounded-md bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-300"
                      }
                    >
                      {finding.status}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3.5 font-mono text-xs text-slate-300">
                    {finding.tool}
                  </td>
                  <td className="px-4 py-3.5">
                    <p className="font-medium text-slate-100">{finding.title}</p>
                    <p className="mt-0.5 font-mono text-xs text-slate-500">{finding.rule_id}</p>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3.5 font-mono text-xs text-slate-300">
                    {finding.file_path}
                    {finding.line_number !== null ? `:${finding.line_number}` : ""}
                  </td>
                  <td className="whitespace-nowrap px-5 py-3.5 text-right text-xs text-slate-400">
                    {new Date(finding.last_seen_at).toLocaleString()}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
