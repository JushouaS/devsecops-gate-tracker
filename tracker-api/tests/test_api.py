from fastapi.testclient import TestClient

from tests.conftest import TEST_API_KEY

AUTH_HEADERS = {"X-API-Key": TEST_API_KEY}

FINDING_SQLI = {
    "tool": "semgrep",
    "rule_id": "python.lang.security.audit.formatted-sql-query",
    "title": "SQL Injection via f-string",
    "severity": "CRITICAL",
    "file_path": "target-app/main.py",
    "line_number": 35,
    "remediation": "Use parameterized SQL queries.",
    "raw_metadata": {"cwe": "CWE-89"},
}

FINDING_SECRET = {
    "tool": "trivy",
    "rule_id": "generic-api-key",
    "title": "Hardcoded API secret",
    "severity": "HIGH",
    "file_path": "target-app/main.py",
    "line_number": 10,
    "remediation": "Move secrets to environment variables.",
    "raw_metadata": {"scanner": "trivy-secret"},
}

FINDING_HEADERS = {
    "tool": "nuclei",
    "rule_id": "http-missing-security-headers",
    "title": "Missing security headers",
    "severity": "MEDIUM",
    "file_path": "http://target-app:8001/health",
    "line_number": None,
    "remediation": "Add CSP, HSTS, and X-Frame-Options headers.",
    "raw_metadata": {"template": "http-missing-security-headers"},
}


def test_health(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "database": "ok"}


def test_ingest_auth_required(client: TestClient) -> None:
    payload = {
        "repo_name": "devsecops-gate-tracker",
        "branch": "main",
        "commit_sha": "aaa111",
        "findings": [],
    }

    missing = client.post("/api/scans/ingest", json=payload)
    assert missing.status_code == 401

    wrong = client.post("/api/scans/ingest", json=payload, headers={"X-API-Key": "wrong-key"})
    assert wrong.status_code == 401

    valid = client.post("/api/scans/ingest", json=payload, headers=AUTH_HEADERS)
    assert valid.status_code == 201
    assert valid.json()["scan_run"]["status"] == "PASS"


def test_deduplication_preserves_single_finding(client: TestClient) -> None:
    scan_1 = client.post(
        "/api/scans/ingest",
        headers=AUTH_HEADERS,
        json={
            "repo_name": "devsecops-gate-tracker",
            "branch": "main",
            "commit_sha": "commit-1",
            "pr_number": 1,
            "findings": [FINDING_SQLI, FINDING_SQLI],  # duplicate within same payload
        },
    )
    assert scan_1.status_code == 201
    assert scan_1.json()["ingested_findings"] == 1
    assert scan_1.json()["scan_run"]["status"] == "FAIL"

    findings_after_1 = client.get("/api/findings").json()
    assert findings_after_1["total"] == 1
    first_record = findings_after_1["items"][0]

    scan_2 = client.post(
        "/api/scans/ingest",
        headers=AUTH_HEADERS,
        json={
            "repo_name": "devsecops-gate-tracker",
            "branch": "main",
            "commit_sha": "commit-2",
            "findings": [FINDING_SQLI],
        },
    )
    assert scan_2.status_code == 201
    assert scan_2.json()["resolved_findings"] == 0

    findings_after_2 = client.get("/api/findings").json()
    assert findings_after_2["total"] == 1
    second_record = findings_after_2["items"][0]
    assert second_record["id"] == first_record["id"]
    assert second_record["fingerprint"] == first_record["fingerprint"]
    assert second_record["first_seen_at"] == first_record["first_seen_at"]
    assert second_record["last_seen_at"] >= first_record["last_seen_at"]
    assert second_record["status"] == "OPEN"


def test_auto_resolution_and_reopen(client: TestClient) -> None:
    # 1. Initial scan on main with SQLi + Secret
    r1 = client.post(
        "/api/scans/ingest",
        headers=AUTH_HEADERS,
        json={
            "repo_name": "devsecops-gate-tracker",
            "branch": "main",
            "commit_sha": "c1",
            "findings": [FINDING_SQLI, FINDING_SECRET],
        },
    )
    assert r1.status_code == 201
    assert r1.json()["resolved_findings"] == 0

    # 2. Scan on a separate branch must NOT resolve findings from main
    r2 = client.post(
        "/api/scans/ingest",
        headers=AUTH_HEADERS,
        json={
            "repo_name": "devsecops-gate-tracker",
            "branch": "feature/headers",
            "commit_sha": "c2",
            "findings": [FINDING_HEADERS],
        },
    )
    assert r2.status_code == 201
    assert r2.json()["resolved_findings"] == 0

    # 3. Follow-up scan on main without FINDING_SECRET -> auto-resolves FINDING_SECRET only
    r3 = client.post(
        "/api/scans/ingest",
        headers=AUTH_HEADERS,
        json={
            "repo_name": "devsecops-gate-tracker",
            "branch": "main",
            "commit_sha": "c3",
            "findings": [FINDING_SQLI],
        },
    )
    assert r3.status_code == 201
    assert r3.json()["resolved_findings"] == 1

    resolved = client.get("/api/findings", params={"status": "RESOLVED"}).json()
    assert resolved["total"] == 1
    assert resolved["items"][0]["rule_id"] == FINDING_SECRET["rule_id"]
    assert resolved["items"][0]["resolved_at"] is not None

    open_findings = client.get("/api/findings", params={"status": "OPEN"}).json()
    assert open_findings["total"] == 2  # FINDING_SQLI (main) + FINDING_HEADERS (feature/headers)

    # 4. Reintroduce FINDING_SECRET on main -> reopens it
    r4 = client.post(
        "/api/scans/ingest",
        headers=AUTH_HEADERS,
        json={
            "repo_name": "devsecops-gate-tracker",
            "branch": "main",
            "commit_sha": "c4",
            "findings": [FINDING_SQLI, FINDING_SECRET],
        },
    )
    assert r4.status_code == 201
    assert r4.json()["resolved_findings"] == 0

    reopened = client.get("/api/findings", params={"tool": "trivy"}).json()
    assert reopened["total"] == 1
    assert reopened["items"][0]["status"] == "OPEN"
    assert reopened["items"][0]["resolved_at"] is None


def test_scans_pagination_filters_and_metrics(client: TestClient) -> None:
    client.post(
        "/api/scans/ingest",
        headers=AUTH_HEADERS,
        json={
            "repo_name": "devsecops-gate-tracker",
            "branch": "main",
            "commit_sha": "sha-1",
            "findings": [FINDING_SQLI, FINDING_HEADERS],
        },
    )
    client.post(
        "/api/scans/ingest",
        headers=AUTH_HEADERS,
        json={
            "repo_name": "devsecops-gate-tracker",
            "branch": "main",
            "commit_sha": "sha-2",
            "findings": [FINDING_HEADERS],
        },
    )

    # Paginated scans (newest first)
    page = client.get("/api/scans", params={"limit": 1, "offset": 0}).json()
    assert page["total"] == 2
    assert len(page["items"]) == 1
    assert page["items"][0]["commit_sha"] == "sha-2"
    assert page["items"][0]["status"] == "PASS"

    # Findings filtered by severity & tool
    nuclei_medium = client.get(
        "/api/findings", params={"severity": "MEDIUM", "tool": "nuclei", "status": "OPEN"}
    ).json()
    assert nuclei_medium["total"] == 1

    # Metrics summary
    summary = client.get("/api/metrics/summary").json()
    assert summary["total_open"] == 1
    assert summary["critical_high_open"] == 0
    assert summary["resolved_count"] == 1
    assert summary["last_gate_status"] == "PASS"
    assert len(summary["trend"]) == 2
    assert summary["trend"][0]["commit_sha"] == "sha-1"
    assert summary["trend"][0]["resolved_findings"] == 0
    assert summary["trend"][1]["commit_sha"] == "sha-2"
    assert summary["trend"][1]["resolved_findings"] == 1
