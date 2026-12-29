from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Query

from db import get_connection, init_db

# DEMO VULN: Hardcoded Secret
API_SECRET = "sk_live_demo_1234567890abcdef"


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_db()
    yield


# DEMO VULN: Missing Security Headers
# Intentionally omits security headers middleware (e.g., CSP, X-Frame-Options, HSTS, X-Content-Type-Options).
app = FastAPI(
    title="DevSecOps Target App",
    description="Demo FastAPI service scanned by Semgrep, Trivy, and Nuclei.",
    version="0.1.1",
    lifespan=lifespan,
)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/users")
def get_users(username: str = Query(..., description="Username to search for")) -> dict[str, list[dict[str, Any]]]:
    # DEMO VULN: SQLi
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    with get_connection() as conn:
        rows = conn.execute(query).fetchall()
    return {"users": [dict(row) for row in rows]}


@app.get("/config-check")
def config_check() -> dict[str, Any]:
    # DEMO VULN: Hardcoded Secret
    return {
        "configured": bool(API_SECRET),
        "key_prefix": API_SECRET[:8],
    }
