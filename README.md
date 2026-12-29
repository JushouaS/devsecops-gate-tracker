# DevSecOps Gate Tracker

End-to-end CI/CD Security Gate & Vulnerability Lifecycle Platform combining **SAST (Semgrep)**, **Container & Secret Scanning (Trivy)**, and **DAST (Nuclei)** with automated PR gating, finding deduplication, auto-resolution tracking, and a real-time Security Operations dashboard.

## Architecture

```mermaid
flowchart LR
    PR["Pull Request / Push to main"] --> GHA["GitHub Actions (security-gate.yml)"]
    subgraph Scanners["Automated Security Scanners"]
        SG["Semgrep (SAST)"]
        TV["Trivy (Container & Secrets)"]
        NU["Nuclei (DAST vs target-app)"]
    end
    GHA --> SG & TV & NU
    SG & TV & NU --> PARSER["scripts/parse_and_upload.py\n(Normalize, Fingerprint, Gate)"]
    PARSER -->|"PR Comment (Markdown)"| PR
    PARSER -->|"POST /api/scans/ingest (X-API-Key)"| API["tracker-api\n(FastAPI + SQLAlchemy 2.0)"]
    API --> DB[("PostgreSQL 16\nRelational + JSONB Metadata")]
    UI["dashboard\n(React + Vite + Tailwind + Recharts)"] -->|"REST API"| API
```

## Key Features

- **Multi-Scanner CI Security Gate (`.github/workflows/security-gate.yml`):** Runs Semgrep, Trivy, and Nuclei against `target-app`, posts/updates a single PR summary comment, archives raw JSON/JSONL artifacts, and blocks merges on findings `>= HIGH`.
- **Deterministic Deduplication & Auto-Resolution (`tracker-api/`):** Fingerprints findings via SHA-256 (`tool:rule_id:file_path:title`), preserves lifecycle timestamps (`first_seen_at`, `last_seen_at`, `resolved_at`), and automatically resolves findings that disappear in subsequent scans on the same `repo_name` + `branch`.
- **Security-Ops Dashboard (`dashboard/`):** Real-time KPI cards, Open vs. Resolved remediation trend chart (Recharts), Recent Scan Runs feed, multi-facet findings filters, and a slide-over detail drawer displaying remediation guidance and raw JSONB scanner metadata.
- **Intentionally Vulnerable Target (`target-app/`):** Minimal FastAPI + SQLite app containing clearly labeled demo vulnerabilities (SQLi, hardcoded secret, missing security headers) to exercise all three scanners end-to-end.

## Quickstart (1 Command)

1. *(Optional)* Copy `.env.example` to `.env` and customize ports or credentials:
   ```bash
   cp .env.example .env
   ```
2. Start the entire stack (`target-app`, `postgres`, `tracker-api`, and `dashboard`):
   ```bash
   docker compose up -d --build
   ```
3. Seed 4 realistic historical scan runs (failing PRs with Critical/High findings followed by fixing commits that auto-resolve to `PASS`):
   ```bash
   python scripts/seed_demo_data.py
   ```
4. Open the services locally:
   - **Dashboard:** http://localhost:5173
   - **Tracker API Docs (Swagger):** http://localhost:8000/docs
   - **Vulnerable Target App:** http://localhost:8001/health

> **Note:** If you already run a local PostgreSQL server on port `5432`, set `POSTGRES_PORT=5433` in `.env` before running `docker compose up -d --build`.

## Running Automated Tests

```bash
# Backend API tests (auth, deduplication, auto-resolution, metrics)
cd tracker-api && pytest -v

# Report parser & gate enforcer unit tests (Semgrep, Trivy, Nuclei fixtures)
cd scripts && pytest -v
```

## Demo & Screenshots

- **Live Demo PR (Security Gate in Action):** _[Add link to your GitHub PR showing the automated Security Gate comment & status check]_
- **Dashboard Screenshot:**

  > _Replace this placeholder with a screenshot of `http://localhost:5173` after running `scripts/seed_demo_data.py`:_
  > `![DevSecOps Gate Tracker Dashboard](docs/dashboard-screenshot.png)`
