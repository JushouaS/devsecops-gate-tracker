import { GitBranch, GitCommitHorizontal, GitPullRequest } from "lucide-react";
import type { ScanRun } from "../types";

interface ScanRunsSidebarProps {
  scans: ScanRun[];
}

export function ScanRunsSidebar({ scans }: ScanRunsSidebarProps) {
  return (
    <aside className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-sm">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Recent Scan Runs</h2>
          <p className="text-xs text-slate-400">Newest CI gate evaluations</p>
        </div>
        <span className="rounded-md bg-slate-800 px-2 py-0.5 text-xs font-medium text-slate-300">
          {scans.length}
        </span>
      </div>

      {scans.length === 0 ? (
        <p className="py-10 text-center text-xs text-slate-500">No scan runs recorded yet.</p>
      ) : (
        <ul className="space-y-3">
          {scans.map((scan) => (
            <li
              key={scan.id}
              className="rounded-lg border border-slate-800/90 bg-slate-950/60 p-3 transition hover:border-slate-700"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-mono text-xs text-sky-300">
                  <GitCommitHorizontal className="h-3.5 w-3.5 text-slate-400" />
                  <span>{scan.commit_sha.slice(0, 8)}</span>
                </div>
                <span
                  className={
                    scan.status === "PASS"
                      ? "rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-300"
                      : "rounded-full border border-rose-500/30 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-300"
                  }
                >
                  {scan.status}
                </span>
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                <span className="inline-flex items-center gap-1">
                  <GitBranch className="h-3 w-3" />
                  {scan.branch}
                </span>
                {scan.pr_number !== null && (
                  <span className="inline-flex items-center gap-1 text-slate-300">
                    <GitPullRequest className="h-3 w-3 text-indigo-400" />
                    PR #{scan.pr_number}
                  </span>
                )}
              </div>

              <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
                <span>
                  {scan.total_findings} total ({scan.high_critical_count} high/crit)
                </span>
                <span>{new Date(scan.created_at).toLocaleString()}</span>
              </div>
            </li>
          ))}
        </ul>
      )}
    </aside>
  );
}
