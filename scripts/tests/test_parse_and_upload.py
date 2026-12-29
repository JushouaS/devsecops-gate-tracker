from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from parse_and_upload import (
    compute_fingerprint,
    deduplicate_findings,
    evaluate_gate,
    main,
    parse_nuclei,
    parse_semgrep,
    parse_trivy,
    render_markdown,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
SEMGREP_FIXTURE = FIXTURES_DIR / "semgrep_sample.json"
TRIVY_FIXTURE = FIXTURES_DIR / "trivy_sample.json"
NUCLEI_FIXTURE = FIXTURES_DIR / "nuclei_sample.jsonl"


def test_parse_semgrep_normalization_and_fingerprint() -> None:
    findings = parse_semgrep(SEMGREP_FIXTURE)
    assert len(findings) == 2

    sqli = findings[0]
    assert sqli["tool"] == "semgrep"
    assert sqli["severity"] == "HIGH"
    assert sqli["file_path"] == "target-app/main.py"
    assert sqli["line_number"] == 35
    assert sqli["fingerprint"] == compute_fingerprint(
        "semgrep", sqli["rule_id"], sqli["file_path"], sqli["title"]
    )
    assert len(sqli["fingerprint"]) == 64

    warning = findings[1]
    assert warning["severity"] == "MEDIUM"


def test_parse_trivy_secrets_and_vulnerabilities() -> None:
    findings = parse_trivy(TRIVY_FIXTURE)
    assert len(findings) == 2

    by_rule = {f["rule_id"]: f for f in findings}
    assert by_rule["generic-api-key"]["severity"] == "HIGH"
    assert by_rule["generic-api-key"]["line_number"] == 10
    assert by_rule["generic-api-key"]["tool"] == "trivy"

    assert by_rule["CVE-2024-99999"]["severity"] == "CRITICAL"
    assert "Upgrade starlette from 0.41.3 to 0.42.0." in by_rule["CVE-2024-99999"]["remediation"]


def test_parse_nuclei_jsonl() -> None:
    findings = parse_nuclei(NUCLEI_FIXTURE)
    assert len(findings) == 2

    headers = findings[0]
    assert headers["tool"] == "nuclei"
    assert headers["rule_id"] == "http-missing-security-headers"
    assert headers["severity"] == "MEDIUM"
    assert headers["file_path"] == "http://localhost:8001/health"
    assert headers["line_number"] is None

    docs = findings[1]
    assert docs["severity"] == "INFO"


def test_markdown_summary_generation(tmp_path: Path) -> None:
    findings = deduplicate_findings(
        parse_semgrep(SEMGREP_FIXTURE) + parse_trivy(TRIVY_FIXTURE) + parse_nuclei(NUCLEI_FIXTURE)
    )
    payload = {
        "repo_name": "devsecops-gate-tracker",
        "branch": "feature/security-gate",
        "commit_sha": "1234567890abcdef",
        "pr_number": 42,
        "status": evaluate_gate(findings, "high"),
        "findings": findings,
    }

    md = render_markdown(payload, fail_on="high")
    assert "## DevSecOps Security Gate: **FAIL**" in md
    assert "| CRITICAL | 1 |" in md
    assert "| HIGH | 2 |" in md
    assert "| MEDIUM | 2 |" in md
    assert "| INFO | 1 |" in md
    assert "| **Total** | **6** |" in md
    assert "### Top Findings" in md
    assert "CVE-2024-99999" in md


def test_cli_exit_code_1_when_threshold_exceeded_without_api_url(tmp_path: Path) -> None:
    md_out = tmp_path / "pr_comment.md"
    exit_code = main(
        [
            "--semgrep",
            str(SEMGREP_FIXTURE),
            "--trivy",
            str(TRIVY_FIXTURE),
            "--nuclei",
            str(NUCLEI_FIXTURE),
            "--repo",
            "devsecops-gate-tracker",
            "--branch",
            "main",
            "--commit",
            "deadbeef1234",
            "--pr",
            "7",
            "--fail-on",
            "high",
            "--markdown-out",
            str(md_out),
        ]
    )

    assert exit_code == 1
    assert md_out.exists()
    content = md_out.read_text(encoding="utf-8")
    assert "**FAIL**" in content
    assert "`#7`" in content


def test_cli_exit_code_0_when_below_threshold(tmp_path: Path) -> None:
    md_out = tmp_path / "pass_comment.md"
    # Nuclei fixture only has MEDIUM and INFO -> passes when --fail-on high
    exit_code = main(
        [
            "--nuclei",
            str(NUCLEI_FIXTURE),
            "--repo",
            "devsecops-gate-tracker",
            "--branch",
            "main",
            "--commit",
            "cafebabe1234",
            "--fail-on",
            "high",
            "--markdown-out",
            str(md_out),
        ]
    )

    assert exit_code == 0
    assert "**PASS**" in md_out.read_text(encoding="utf-8")


def test_cli_uploads_to_tracker_api_when_api_url_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_post(url: str, json: dict[str, Any], headers: dict[str, str], timeout: int) -> MagicMock:
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers
        captured["timeout"] = timeout
        resp = MagicMock()
        resp.json.return_value = {"scan_run": {"id": "123"}, "ingested_findings": len(json["findings"])}
        resp.raise_for_status.return_value = None
        return resp

    monkeypatch.setattr("parse_and_upload.requests.post", fake_post)

    exit_code = main(
        [
            "--nuclei",
            str(NUCLEI_FIXTURE),
            "--repo",
            "devsecops-gate-tracker",
            "--branch",
            "main",
            "--commit",
            "abc12345",
            "--api-url",
            "http://localhost:8000/",
            "--api-key",
            "super-secret-key",
            "--fail-on",
            "high",
        ]
    )

    assert exit_code == 0
    assert captured["url"] == "http://localhost:8000/api/scans/ingest"
    assert captured["headers"]["X-API-Key"] == "super-secret-key"
    assert captured["json"]["repo_name"] == "devsecops-gate-tracker"
    assert captured["json"]["status"] == "PASS"
    assert len(captured["json"]["findings"]) == 2
