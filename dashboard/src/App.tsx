import { useCallback, useEffect, useState } from "react";
import { RefreshCw, Shield } from "lucide-react";
import { getFindings, getMetricsSummary, getScans } from "./api";
import { FindingDrawer } from "./components/FindingDrawer";
import { FindingsTable } from "./components/FindingsTable";
import { KpiCards } from "./components/KpiCards";
import { ScanRunsSidebar } from "./components/ScanRunsSidebar";
import { TrendChart } from "./components/TrendChart";
import type {
  Finding,
  FindingStatus,
  MetricsSummary,
  ScanRun,
  Severity,
  ToolName,
} from "./types";

export default function App() {
  const [summary, setSummary] = useState<MetricsSummary | null>(null);
  const [scans, setScans] = useState<ScanRun[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const [statusFilter, setStatusFilter] = useState<FindingStatus | "ALL">("ALL");
  const [severityFilter, setSeverityFilter] = useState<Severity | "ALL">("ALL");
  const [toolFilter, setToolFilter] = useState<ToolName | "ALL">("ALL");

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [metricsRes, scansRes, findingsRes] = await Promise.all([
        getMetricsSummary(),
        getScans(10, 0),
        getFindings({
          status: statusFilter,
          severity: severityFilter,
          tool: toolFilter,
        }),
      ]);
      setSummary(metricsRes);
      setScans(scansRes.items);
      setFindings(findingsRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard data");
    } finally {
      setLoading(false);
    }
  }, [statusFilter, severityFilter, toolFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800/90 bg-slate-900/60 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 text-sky-400 ring-1 ring-sky-500/30">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-semibold tracking-tight text-slate-100">
                DevSecOps Gate Tracker
              </h1>
              <p className="text-xs text-slate-400">
                SAST (Semgrep) &bull; Container &amp; Secrets (Trivy) &bull; DAST (Nuclei)
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            Unable to reach Tracker API: {error}
          </div>
        )}

        <KpiCards summary={summary} />

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <TrendChart trend={summary?.trend ?? []} />
          </div>
          <div className="lg:col-span-1">
            <ScanRunsSidebar scans={scans} />
          </div>
        </div>

        <FindingsTable
          findings={findings}
          statusFilter={statusFilter}
          severityFilter={severityFilter}
          toolFilter={toolFilter}
          onStatusChange={setStatusFilter}
          onSeverityChange={setSeverityFilter}
          onToolChange={setToolFilter}
          onSelectFinding={setSelectedFinding}
        />
      </main>

      <FindingDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
