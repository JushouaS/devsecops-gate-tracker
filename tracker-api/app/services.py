import hashlib

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import (
    Finding,
    FindingStatus,
    GateStatus,
    ScanRun,
    ScanRunFinding,
    Severity,
    utc_now,
)
from app.schemas import (
    FindingInput,
    MetricsSummaryResponse,
    ScanIngestRequest,
    TrendPoint,
)

HIGH_SEVERITIES = {Severity.CRITICAL.value, Severity.HIGH.value}


def compute_fingerprint(tool: str, rule_id: str, file_path: str, title: str) -> str:
    raw = f"{tool}:{rule_id}:{file_path}:{title}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def ingest_scan(db: Session, payload: ScanIngestRequest) -> tuple[ScanRun, int, int]:
    now = utc_now()

    # Deduplicate incoming findings within the same scan payload by fingerprint
    deduped: dict[str, FindingInput] = {}
    for item in payload.findings:
        fp = compute_fingerprint(item.tool.value, item.rule_id, item.file_path, item.title)
        deduped[fp] = item

    total_findings = len(deduped)
    high_critical_count = sum(
        1 for item in deduped.values() if item.severity.value in HIGH_SEVERITIES
    )
    gate_status = (
        payload.status.value
        if payload.status is not None
        else (GateStatus.FAIL.value if high_critical_count > 0 else GateStatus.PASS.value)
    )

    scan_run = ScanRun(
        repo_name=payload.repo_name,
        branch=payload.branch,
        commit_sha=payload.commit_sha,
        pr_number=payload.pr_number,
        status=gate_status,
        total_findings=total_findings,
        high_critical_count=high_critical_count,
        created_at=now,
    )
    db.add(scan_run)
    db.flush()

    incoming_fingerprints = set(deduped.keys())

    # Upsert findings by fingerprint
    existing_by_fp: dict[str, Finding] = {}
    if incoming_fingerprints:
        existing_rows = db.scalars(
            select(Finding).where(Finding.fingerprint.in_(incoming_fingerprints))
        ).all()
        existing_by_fp = {row.fingerprint: row for row in existing_rows}

    for fp, item in deduped.items():
        finding = existing_by_fp.get(fp)
        if finding is None:
            finding = Finding(
                fingerprint=fp,
                tool=item.tool.value,
                rule_id=item.rule_id,
                title=item.title,
                severity=item.severity.value,
                file_path=item.file_path,
                line_number=item.line_number,
                remediation=item.remediation,
                raw_metadata=item.raw_metadata,
                status=FindingStatus.OPEN.value,
                first_seen_at=now,
                last_seen_at=now,
                resolved_at=None,
            )
            db.add(finding)
            db.flush()
        else:
            finding.severity = item.severity.value
            finding.line_number = item.line_number
            finding.remediation = item.remediation
            finding.raw_metadata = item.raw_metadata
            finding.status = FindingStatus.OPEN.value
            finding.last_seen_at = now
            finding.resolved_at = None

        db.add(ScanRunFinding(scan_run_id=scan_run.id, finding_id=finding.id))

    # Auto-resolve previously OPEN findings for the same repo_name + branch absent in this scan
    stale_stmt = (
        select(Finding)
        .join(ScanRunFinding, ScanRunFinding.finding_id == Finding.id)
        .join(ScanRun, ScanRun.id == ScanRunFinding.scan_run_id)
        .where(
            ScanRun.repo_name == payload.repo_name,
            ScanRun.branch == payload.branch,
            ScanRun.id != scan_run.id,
            Finding.status == FindingStatus.OPEN.value,
        )
        .distinct()
    )
    if incoming_fingerprints:
        stale_stmt = stale_stmt.where(Finding.fingerprint.not_in(incoming_fingerprints))

    stale_findings = db.scalars(stale_stmt).all()
    for stale in stale_findings:
        stale.status = FindingStatus.RESOLVED.value
        stale.resolved_at = now

    db.commit()
    db.refresh(scan_run)
    return scan_run, total_findings, len(stale_findings)


def get_metrics_summary(db: Session) -> MetricsSummaryResponse:
    total_open = db.scalar(
        select(func.count(Finding.id)).where(Finding.status == FindingStatus.OPEN.value)
    ) or 0

    critical_high_open = db.scalar(
        select(func.count(Finding.id)).where(
            Finding.status == FindingStatus.OPEN.value,
            Finding.severity.in_(HIGH_SEVERITIES),
        )
    ) or 0

    resolved_count = db.scalar(
        select(func.count(Finding.id)).where(Finding.status == FindingStatus.RESOLVED.value)
    ) or 0

    latest_scan = db.scalar(
        select(ScanRun).order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).limit(1)
    )
    last_gate_status = GateStatus(latest_scan.status) if latest_scan else None

    scans_asc = db.scalars(
        select(ScanRun).order_by(ScanRun.created_at.asc(), ScanRun.id.asc())
    ).all()

    links_rows = db.execute(
        select(ScanRunFinding.scan_run_id, ScanRunFinding.finding_id)
    ).all()
    finding_ids_by_scan: dict[object, set[object]] = {}
    for scan_id, finding_id in links_rows:
        finding_ids_by_scan.setdefault(scan_id, set()).add(finding_id)

    seen_by_scope: dict[tuple[str, str], set[object]] = {}
    trend: list[TrendPoint] = []
    for s in scans_asc:
        scope = (s.repo_name, s.branch)
        current_ids = finding_ids_by_scan.get(s.id, set())
        previously_seen = seen_by_scope.setdefault(scope, set())
        resolved_at_scan = len(previously_seen - current_ids)
        previously_seen.update(current_ids)

        trend.append(
            TrendPoint(
                scan_id=s.id,
                repo_name=s.repo_name,
                branch=s.branch,
                commit_sha=s.commit_sha,
                status=GateStatus(s.status),
                total_findings=s.total_findings,
                high_critical_count=s.high_critical_count,
                resolved_findings=resolved_at_scan,
                created_at=s.created_at,
            )
        )

    return MetricsSummaryResponse(
        total_open=total_open,
        critical_high_open=critical_high_open,
        resolved_count=resolved_count,
        last_gate_status=last_gate_status,
        trend=trend,
    )
