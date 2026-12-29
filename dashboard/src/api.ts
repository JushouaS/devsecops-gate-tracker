import type {
  FindingStatus,
  FindingsList,
  MetricsSummary,
  PaginatedScans,
  Severity,
  ToolName,
} from "./types";

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "http://localhost:8000").replace(/\/$/, "");

async function fetchJson<T>(path: string): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`);
  if (!response.ok) {
    throw new Error(`API error ${response.status}: ${response.statusText}`);
  }
  return response.json() as Promise<T>;
}

export function getMetricsSummary(): Promise<MetricsSummary> {
  return fetchJson<MetricsSummary>("/api/metrics/summary");
}

export function getScans(limit = 15, offset = 0): Promise<PaginatedScans> {
  return fetchJson<PaginatedScans>(`/api/scans?limit=${limit}&offset=${offset}`);
}

export interface FindingsQuery {
  status?: FindingStatus | "ALL";
  severity?: Severity | "ALL";
  tool?: ToolName | "ALL";
}

export function getFindings(filters: FindingsQuery = {}): Promise<FindingsList> {
  const params = new URLSearchParams();
  if (filters.status && filters.status !== "ALL") {
    params.set("status", filters.status);
  }
  if (filters.severity && filters.severity !== "ALL") {
    params.set("severity", filters.severity);
  }
  if (filters.tool && filters.tool !== "ALL") {
    params.set("tool", filters.tool);
  }
  const qs = params.toString();
  return fetchJson<FindingsList>(`/api/findings${qs ? `?${qs}` : ""}`);
}
