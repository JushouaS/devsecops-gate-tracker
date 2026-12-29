from datetime import datetime
from typing import Any
import uuid

from pydantic import BaseModel, ConfigDict, Field

from app.models import FindingStatus, GateStatus, Severity, ToolName


class FindingInput(BaseModel):
    tool: ToolName
    rule_id: str = Field(..., min_length=1, max_length=255)
    title: str = Field(..., min_length=1, max_length=512)
    severity: Severity
    file_path: str = Field(..., min_length=1, max_length=1024)
    line_number: int | None = None
    remediation: str = ""
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class ScanIngestRequest(BaseModel):
    repo_name: str = Field(..., min_length=1, max_length=255)
    branch: str = Field(..., min_length=1, max_length=255)
    commit_sha: str = Field(..., min_length=1, max_length=64)
    pr_number: int | None = None
    status: GateStatus | None = None
    findings: list[FindingInput] = Field(default_factory=list)


class ScanRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    repo_name: str
    branch: str
    commit_sha: str
    pr_number: int | None
    status: GateStatus
    total_findings: int
    high_critical_count: int
    created_at: datetime


class ScanIngestResponse(BaseModel):
    scan_run: ScanRunResponse
    ingested_findings: int
    resolved_findings: int


class PaginatedScansResponse(BaseModel):
    items: list[ScanRunResponse]
    total: int
    limit: int
    offset: int


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    fingerprint: str
    tool: ToolName
    rule_id: str
    title: str
    severity: Severity
    file_path: str
    line_number: int | None
    remediation: str
    raw_metadata: dict[str, Any]
    status: FindingStatus
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None


class FindingsListResponse(BaseModel):
    items: list[FindingResponse]
    total: int


class TrendPoint(BaseModel):
    scan_id: uuid.UUID
    repo_name: str
    branch: str
    commit_sha: str
    status: GateStatus
    total_findings: int
    high_critical_count: int
    resolved_findings: int
    created_at: datetime


class MetricsSummaryResponse(BaseModel):
    total_open: int
    critical_high_open: int
    resolved_count: int
    last_gate_status: GateStatus | None
    trend: list[TrendPoint]
