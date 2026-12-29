export type GateStatus = "PASS" | "FAIL";
export type FindingStatus = "OPEN" | "RESOLVED";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type ToolName = "semgrep" | "trivy" | "nuclei";

export interface ScanRun {
  id: string;
  repo_name: string;
  branch: string;
  commit_sha: string;
  pr_number: number | null;
  status: GateStatus;
  total_findings: number;
  high_critical_count: number;
  created_at: string;
}

export interface PaginatedScans {
  items: ScanRun[];
  total: number;
  limit: number;
  offset: number;
}

export interface Finding {
  id: string;
  fingerprint: string;
  tool: ToolName;
  rule_id: string;
  title: string;
  severity: Severity;
  file_path: string;
  line_number: number | null;
  remediation: string;
  raw_metadata: Record<string, unknown>;
  status: FindingStatus;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
}

export interface FindingsList {
  items: Finding[];
  total: number;
}

export interface TrendPoint {
  scan_id: string;
  repo_name: string;
  branch: string;
  commit_sha: string;
  status: GateStatus;
  total_findings: number;
  high_critical_count: number;
  resolved_findings: number;
  created_at: string;
}

export interface MetricsSummary {
  total_open: number;
  critical_high_open: number;
  resolved_count: number;
  last_gate_status: GateStatus | null;
  trend: TrendPoint[];
}
