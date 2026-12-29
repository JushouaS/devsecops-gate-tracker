import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck } from "lucide-react";
import type { MetricsSummary } from "../types";

interface KpiCardsProps {
  summary: MetricsSummary | null;
}

export function KpiCards({ summary }: KpiCardsProps) {
  const gateStatus = summary?.last_gate_status ?? null;

  return (
    <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-sm">
        <div className="flex items-center justify-between text-slate-400">
          <span className="text-xs font-medium uppercase tracking-wider">Open Findings</span>
          <ShieldAlert className="h-4 w-4 text-amber-400" />
        </div>
        <p className="mt-3 text-3xl font-semibold text-slate-100">
          {summary ? summary.total_open : "--"}
        </p>
        <p className="mt-1 text-xs text-slate-500">Active vulnerabilities across branches</p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-sm">
        <div className="flex items-center justify-between text-slate-400">
          <span className="text-xs font-medium uppercase tracking-wider">Critical &amp; High Open</span>
          <AlertTriangle className="h-4 w-4 text-rose-400" />
        </div>
        <p className="mt-3 text-3xl font-semibold text-rose-400">
          {summary ? summary.critical_high_open : "--"}
        </p>
        <p className="mt-1 text-xs text-slate-500">Blocking gate threshold (&ge; HIGH)</p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-sm">
        <div className="flex items-center justify-between text-slate-400">
          <span className="text-xs font-medium uppercase tracking-wider">Resolved Findings</span>
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
        </div>
        <p className="mt-3 text-3xl font-semibold text-emerald-400">
          {summary ? summary.resolved_count : "--"}
        </p>
        <p className="mt-1 text-xs text-slate-500">Auto-resolved by clean follow-up scans</p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-sm">
        <div className="flex items-center justify-between text-slate-400">
          <span className="text-xs font-medium uppercase tracking-wider">Last Gate Status</span>
          <ShieldCheck className="h-4 w-4 text-sky-400" />
        </div>
        <div className="mt-3 flex items-center gap-2">
          {gateStatus === "PASS" ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/15 px-3 py-1 text-sm font-semibold text-emerald-300">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              PASS
            </span>
          ) : gateStatus === "FAIL" ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/15 px-3 py-1 text-sm font-semibold text-rose-300">
              <span className="h-2 w-2 rounded-full bg-rose-400" />
              FAIL
            </span>
          ) : (
            <span className="text-sm text-slate-500">No scans yet</span>
          )}
        </div>
        <p className="mt-2 text-xs text-slate-500">Most recent CI security gate evaluation</p>
      </div>
    </section>
  );
}
