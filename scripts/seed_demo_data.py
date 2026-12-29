"""Seed tracker-api with 4 realistic historical scan runs showing FAIL -> auto-resolution -> PASS."""

from __future__ import annotations

import os
import sys
from typing import Any

import requests

API_URL = os.getenv("TRACKER_API_URL", "http://localhost:8000").rstrip("/")
API_KEY = os.getenv("TRACKER_API_KEY", "dev_local_tracker_api_key")

FINDING_SQLI: dict[str, Any] = {
    "tool": "semgrep",
    "rule_id": "python.lang.security.audit.formatted-sql-query",
    "title": "SQL injection via f-string query in /users endpoint",
    "severity": "CRITICAL",
    "file_path": "target-app/main.py",
    "line_number": 35,
    "remediation": "Use parameterized SQLite queries (`conn.execute('SELECT ... WHERE username = ?', (username,))`).",
    "raw_metadata": {"cwe": "CWE-89", "owasp": "A03:2021-Injection", "confidence": "HIGH"},
}

FINDING_HARDCODED_SECRET: dict[str, Any] = {
    "tool": "trivy",
    "rule_id": "generic-api-key",
    "title": "Hardcoded API secret detected in source code",
    "severity": "HIGH",
    "file_path": "target-app/main.py",
    "line_number": 10,
    "remediation": "Remove API_SECRET from source code, load via os.environ, and rotate the exposed credential.",
    "raw_metadata": {"category": "Secret", "match_redacted": "sk_live_demo_***"},
}

FINDING_DEPENDENCY_CVE: dict[str, Any] = {
    "tool": "trivy",
    "rule_id": "CVE-2024-47874",
    "title": "starlette: Multipart form DoS via unbounded memory allocation",
    "severity": "HIGH",
    "file_path": "target-app/requirements.txt",
    "line_number": None,
    "remediation": "Upgrade starlette to >= 0.40.0 (via fastapi >= 0.115.3).",
    "raw_metadata": {"package": "starlette", "installed": "0.38.6", "fixed": "0.40.0"},
}

FINDING_MISSING_HEADERS: dict[str, Any] = {
    "tool": "nuclei",
    "rule_id": "http-missing-security-headers",
    "title": "Missing HTTP security headers (CSP, HSTS, X-Frame-Options)",
    "severity": "MEDIUM",
    "file_path": "http://localhost:8001/health",
    "line_number": None,
    "remediation": "Add FastAPI middleware setting Content-Security-Policy, Strict-Transport-Security, and X-Frame-Options.",
    "raw_metadata": {"template": "http-missing-security-headers", "matched_at": "http://localhost:8001/health"},
}

DEMO_SCANS: list[dict[str, Any]] = [
    {
        "repo_name": "devsecops-gate-tracker",
        "branch": "main",
        "commit_sha": "a1b2c3d4e5f60001",
        "pr_number": 10,
        "status": "FAIL",
        "findings": [FINDING_SQLI, FINDING_HARDCODED_SECRET, FINDING_MISSING_HEADERS],
    },
    {
        "repo_name": "devsecops-gate-tracker",
        "branch": "main",
        "commit_sha": "b2c3d4e5f6a10002",
        "pr_number": 11,
        "status": "FAIL",
        "findings": [
            FINDING_SQLI,
            FINDING_HARDCODED_SECRET,
            FINDING_DEPENDENCY_CVE,
            FINDING_MISSING_HEADERS,
        ],
    },
    {
        "repo_name": "devsecops-gate-tracker",
        "branch": "main",
        "commit_sha": "c3d4e5f6a1b20003",
        "pr_number": 12,
        "status": "FAIL",
        "findings": [FINDING_SQLI, FINDING_MISSING_HEADERS],
    },
    {
        "repo_name": "devsecops-gate-tracker",
        "branch": "main",
        "commit_sha": "d4e5f6a1b2c30004",
        "pr_number": 13,
        "status": "PASS",
        "findings": [FINDING_MISSING_HEADERS],
    },
]


def main() -> int:
    endpoint = f"{API_URL}/api/scans/ingest"
    headers = {"Content-Type": "application/json", "X-API-Key": API_KEY}

    print(f"Seeding {len(DEMO_SCANS)} historical scan runs into {endpoint}...")
    for idx, scan in enumerate(DEMO_SCANS, start=1):
        resp = requests.post(endpoint, json=scan, headers=headers, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        run = data["scan_run"]
        print(
            f"  [{idx}/{len(DEMO_SCANS)}] PR #{run['pr_number']} ({run['commit_sha'][:8]}) -> "
            f"{run['status']} | ingested={data['ingested_findings']} | auto_resolved={data['resolved_findings']}"
        )

    print("Done! Open http://localhost:5173 to view the Security Gate Dashboard.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
