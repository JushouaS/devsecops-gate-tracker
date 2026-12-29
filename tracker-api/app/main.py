from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.auth import verify_api_key
from app.config import settings
from app.database import get_db, init_db
from app.models import Finding, FindingStatus, ScanRun, Severity, ToolName
from app.schemas import (
    FindingResponse,
    FindingsListResponse,
    MetricsSummaryResponse,
    PaginatedScansResponse,
    ScanIngestRequest,
    ScanIngestResponse,
    ScanRunResponse,
)
from app.services import get_metrics_summary, ingest_scan


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_db()
    yield


app = FastAPI(
    title="DevSecOps Gate Tracker API",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, str]:
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database unavailable: {exc}",
        ) from exc
    return {"status": "ok", "database": "ok"}


@app.post(
    "/api/scans/ingest",
    response_model=ScanIngestResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(verify_api_key)],
)
def ingest_scan_endpoint(
    payload: ScanIngestRequest,
    db: Session = Depends(get_db),
) -> ScanIngestResponse:
    scan_run, ingested_count, resolved_count = ingest_scan(db, payload)
    return ScanIngestResponse(
        scan_run=ScanRunResponse.model_validate(scan_run),
        ingested_findings=ingested_count,
        resolved_findings=resolved_count,
    )


@app.get("/api/scans", response_model=PaginatedScansResponse)
def list_scans(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    repo_name: str | None = Query(default=None),
    branch: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> PaginatedScansResponse:
    stmt = select(ScanRun)
    count_stmt = select(func.count(ScanRun.id))

    if repo_name is not None:
        stmt = stmt.where(ScanRun.repo_name == repo_name)
        count_stmt = count_stmt.where(ScanRun.repo_name == repo_name)
    if branch is not None:
        stmt = stmt.where(ScanRun.branch == branch)
        count_stmt = count_stmt.where(ScanRun.branch == branch)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).offset(offset).limit(limit)
    ).all()

    return PaginatedScansResponse(
        items=[ScanRunResponse.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@app.get("/api/findings", response_model=FindingsListResponse)
def list_findings(
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    severity: Severity | None = Query(default=None),
    tool: ToolName | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> FindingsListResponse:
    stmt = select(Finding)
    count_stmt = select(func.count(Finding.id))

    if status_filter is not None:
        stmt = stmt.where(Finding.status == status_filter.value)
        count_stmt = count_stmt.where(Finding.status == status_filter.value)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity.value)
        count_stmt = count_stmt.where(Finding.severity == severity.value)
    if tool is not None:
        stmt = stmt.where(Finding.tool == tool.value)
        count_stmt = count_stmt.where(Finding.tool == tool.value)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(Finding.last_seen_at.desc(), Finding.id.desc()).offset(offset).limit(limit)
    ).all()

    return FindingsListResponse(
        items=[FindingResponse.model_validate(row) for row in rows],
        total=total,
    )


@app.get("/api/metrics/summary", response_model=MetricsSummaryResponse)
def metrics_summary(db: Session = Depends(get_db)) -> MetricsSummaryResponse:
    return get_metrics_summary(db)
