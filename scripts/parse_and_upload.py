"""Normalize Semgrep, Trivy, and Nuclei reports, upload to tracker-api, and enforce severity gates."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import requests

SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SEMGREP_SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "ERROR": "HIGH",
    "HIGH": "HIGH",
    "WARNING": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "INFO": "LOW",
    "LOW": "LOW",
}


def compute_fingerprint(tool: str, rule_id: str, file_path: str, title: str) -> str:
    raw = f"{tool}:{rule_id}:{file_path}:{title}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def normalize_severity(value: str | None, *, semgrep: bool = False) -> str:
    key = (value or "INFO").strip().upper()
    if semgrep:
        return SEMGREP_SEVERITY_MAP.get(key, "INFO")
    if key in SEVERITY_RANK:
        return key
    return "INFO"


def _build_finding(
    *,
    tool: str,
    rule_id: str,
    title: str,
    severity: str,
    file_path: str,
    line_number: int | None,
    remediation: str,
    raw_metadata: dict[str, Any],
) -> dict[str, Any]:
    clean_title = title.strip().splitlines()[0][:512] if title.strip() else rule_id
    clean_path = file_path.strip() or "unknown"
    return {
        "fingerprint": compute_fingerprint(tool, rule_id, clean_path, clean_title),
        "tool": tool,
        "rule_id": rule_id,
        "title": clean_title,
        "severity": severity,
        "file_path": clean_path,
        "line_number": line_number,
        "remediation": remediation.strip(),
        "raw_metadata": raw_metadata,
    }


def parse_semgrep(report_path: Path) -> list[dict[str, Any]]:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []

    for item in data.get("results", []):
        extra = item.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}
        start = item.get("start", {}) or {}

        rule_id = str(item.get("check_id") or "semgrep-rule")
        file_path = str(item.get("path") or "unknown")
        message = str(extra.get("message") or rule_id)
        severity = normalize_severity(extra.get("severity"), semgrep=True)
        line_number = start.get("line") if isinstance(start.get("line"), int) else None

        fix = extra.get("fix")
        references = metadata.get("references") or []
        if fix:
            remediation = f"Suggested fix: {fix}"
        elif isinstance(references, list) and references:
            remediation = f"See reference: {references[0]}"
        else:
            remediation = "Review flagged code and apply secure coding practices."

        findings.append(
            _build_finding(
                tool="semgrep",
                rule_id=rule_id,
                title=message,
                severity=severity,
                file_path=file_path,
                line_number=line_number,
                remediation=remediation,
                raw_metadata=item,
            )
        )

    return findings


def parse_trivy(report_path: Path) -> list[dict[str, Any]]:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []

    for result in data.get("Results", []) or []:
        target = str(result.get("Target") or "unknown")

        for vuln in result.get("Vulnerabilities", []) or []:
            rule_id = str(vuln.get("VulnerabilityID") or "trivy-vuln")
            pkg_name = str(vuln.get("PkgName") or "package")
            installed = str(vuln.get("InstalledVersion") or "")
            fixed = str(vuln.get("FixedVersion") or "")
            title = str(vuln.get("Title") or f"{rule_id} in {pkg_name}")
            severity = normalize_severity(vuln.get("Severity"))
            remediation = (
                f"Upgrade {pkg_name} from {installed} to {fixed}."
                if fixed
                else f"Review and mitigate {rule_id} in {pkg_name}."
            )
            findings.append(
                _build_finding(
                    tool="trivy",
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    file_path=target,
                    line_number=None,
                    remediation=remediation,
                    raw_metadata=vuln,
                )
            )

        for secret in result.get("Secrets", []) or []:
            rule_id = str(secret.get("RuleID") or "trivy-secret")
            title = str(secret.get("Title") or f"Hardcoded secret ({rule_id})")
            severity = normalize_severity(secret.get("Severity"))
            line_number = secret.get("StartLine") if isinstance(secret.get("StartLine"), int) else None
            findings.append(
                _build_finding(
                    tool="trivy",
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    file_path=target,
                    line_number=line_number,
                    remediation="Remove hardcoded secret from source control and rotate the credential.",
                    raw_metadata=secret,
                )
            )

        for misconfig in result.get("Misconfigurations", []) or []:
            rule_id = str(misconfig.get("ID") or "trivy-misconfig")
            title = str(misconfig.get("Title") or rule_id)
            severity = normalize_severity(misconfig.get("Severity"))
            resolution = str(misconfig.get("Resolution") or "Fix infrastructure/container misconfiguration.")
            cause = misconfig.get("CauseMetadata") or {}
            line_number = cause.get("StartLine") if isinstance(cause.get("StartLine"), int) else None
            findings.append(
                _build_finding(
                    tool="trivy",
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    file_path=target,
                    line_number=line_number,
                    remediation=resolution,
                    raw_metadata=misconfig,
                )
            )

    return findings


def parse_nuclei(report_path: Path) -> list[dict[str, Any]]:
    raw_text = report_path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []

    records: list[dict[str, Any]] = []
    if raw_text.startswith("["):
        parsed = json.loads(raw_text)
        if isinstance(parsed, list):
            records = [r for r in parsed if isinstance(r, dict)]
    else:
        for line in raw_text.splitlines():
            stripped = line.strip()
            if stripped:
                records.append(json.loads(stripped))

    findings: list[dict[str, Any]] = []
    for item in records:
        info = item.get("info", {}) or {}
        rule_id = str(item.get("template-id") or item.get("templateID") or "nuclei-template")
        title = str(info.get("name") or rule_id)
        severity = normalize_severity(info.get("severity"))
        matched_at = str(item.get("matched-at") or item.get("host") or "unknown")
        remediation = str(
            info.get("remediation")
            or info.get("description")
            or "Review the DAST finding and harden the endpoint."
        )
        findings.append(
            _build_finding(
                tool="nuclei",
                rule_id=rule_id,
                title=title,
                severity=severity,
                file_path=matched_at,
                line_number=None,
                remediation=remediation,
                raw_metadata=item,
            )
        )

    return findings


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[str, dict[str, Any]] = {}
    for finding in findings:
        unique[finding["fingerprint"]] = finding
    return sorted(
        unique.values(),
        key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["tool"], f["file_path"], f["rule_id"]),
    )


def evaluate_gate(findings: list[dict[str, Any]], fail_on: str) -> str:
    threshold = SEVERITY_RANK[fail_on.upper()]
    for finding in findings:
        if SEVERITY_RANK.get(finding["severity"], 0) >= threshold:
            return "FAIL"
    return "PASS"


def build_ingest_payload(
    *,
    repo_name: str,
    branch: str,
    commit_sha: str,
    pr_number: int | None,
    status: str,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "repo_name": repo_name,
        "branch": branch,
        "commit_sha": commit_sha,
        "pr_number": pr_number,
        "status": status,
        "findings": findings,
    }


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(
    payload: dict[str, Any],
    *,
    fail_on: str,
    max_top_findings: int = 15,
) -> str:
    findings: list[dict[str, Any]] = payload["findings"]
    counts = Counter(f["severity"] for f in findings)
    status = payload["status"]
    badge = "PASS" if status == "PASS" else "FAIL"
    short_sha = payload["commit_sha"][:8]

    lines = [
        f"## DevSecOps Security Gate: **{badge}**",
        "",
        f"- **Repository:** `{payload['repo_name']}`",
        f"- **Branch:** `{payload['branch']}`",
        f"- **Commit:** `{short_sha}`",
    ]
    if payload.get("pr_number") is not None:
        lines.append(f"- **PR:** `#{payload['pr_number']}`")
    lines.extend(
        [
            f"- **Fail Threshold:** `{fail_on.upper()}`",
            "",
            "### Summary by Severity",
            "",
            "| Severity | Count |",
            "| --- | ---: |",
        ]
    )

    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")
    lines.append(f"| **Total** | **{len(findings)}** |")
    lines.append("")

    if findings:
        lines.extend(
            [
                "### Top Findings",
                "",
                "| Severity | Tool | Rule | Location | Title |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in findings[:max_top_findings]:
            loc = f"{f['file_path']}:{f['line_number']}" if f.get("line_number") else f["file_path"]
            lines.append(
                f"| {f['severity']} | {f['tool']} | `{_escape_md(f['rule_id'])}` "
                f"| `{_escape_md(loc)}` | {_escape_md(f['title'])} |"
            )
    else:
        lines.append("No security findings detected.")

    lines.append("")
    return "\n".join(lines)


def upload_scan(api_url: str, api_key: str | None, payload: dict[str, Any]) -> dict[str, Any]:
    endpoint = f"{api_url.rstrip('/')}/api/scans/ingest"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key

    response = requests.post(endpoint, json=payload, headers=headers, timeout=30)
    response.raise_for_status()
    return response.json()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Parse Semgrep/Trivy/Nuclei reports, upload to tracker-api, and enforce security gate."
    )
    parser.add_argument("--semgrep", type=Path, default=None, help="Path to Semgrep JSON report")
    parser.add_argument("--trivy", type=Path, default=None, help="Path to Trivy JSON report")
    parser.add_argument("--nuclei", type=Path, default=None, help="Path to Nuclei JSONL report")
    parser.add_argument("--repo", required=True, help="Repository name")
    parser.add_argument("--branch", required=True, help="Git branch name")
    parser.add_argument("--commit", required=True, help="Git commit SHA")
    parser.add_argument("--pr", type=int, default=None, help="Pull request number")
    parser.add_argument("--api-url", default=None, help="Tracker API base URL (optional)")
    parser.add_argument(
        "--api-key",
        default=os.getenv("TRACKER_API_KEY"),
        help="Tracker API key (defaults to TRACKER_API_KEY env var)",
    )
    parser.add_argument(
        "--fail-on",
        type=str.lower,
        choices=["critical", "high", "medium", "low"],
        default="high",
        help="Minimum severity that fails the gate (default: high)",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional output path for GitHub PR Markdown summary",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    raw_findings: list[dict[str, Any]] = []
    if args.semgrep and args.semgrep.exists():
        raw_findings.extend(parse_semgrep(args.semgrep))
    if args.trivy and args.trivy.exists():
        raw_findings.extend(parse_trivy(args.trivy))
    if args.nuclei and args.nuclei.exists():
        raw_findings.extend(parse_nuclei(args.nuclei))

    findings = deduplicate_findings(raw_findings)
    gate_status = evaluate_gate(findings, args.fail_on)

    payload = build_ingest_payload(
        repo_name=args.repo,
        branch=args.branch,
        commit_sha=args.commit,
        pr_number=args.pr,
        status=gate_status,
        findings=findings,
    )

    markdown = render_markdown(payload, fail_on=args.fail_on)
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(markdown, encoding="utf-8")

    if args.api_url:
        upload_scan(args.api_url, args.api_key, payload)

    print(f"Gate status: {gate_status} ({len(findings)} findings, fail-on={args.fail_on.upper()})")
    return 1 if gate_status == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
