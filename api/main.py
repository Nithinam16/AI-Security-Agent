"""
P4-T1 + P4-T2 — FastAPI application.

Endpoints:
    POST /analyze        — trigger full pipeline, return case_id + priority + report_url
    GET  /report/{id}    — return PDF file
    GET  /health         — dependency status check
    POST /webhook/elastic — SIEM alert webhook (async, returns 202)
"""
from __future__ import annotations
import os
from contextlib import asynccontextmanager
from pathlib import Path

import structlog
from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse

from api.models.schemas import AnalyzeRequest, WebhookPayload
from api.routes.webhook import router as webhook_router
from db.session import init_db

log = structlog.get_logger(__name__)
load_dotenv()


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("startup", msg="Initialising DB")
    init_db()
    yield
    log.info("shutdown")


app = FastAPI(
    title="AI Security Agent API",
    description="Autonomous log analysis and incident report generation.",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(webhook_router, prefix="/webhook")


def _validate_log_file_path(file_path: str) -> str:
    """Restrict server-side file ingestion to configured log directories."""
    roots_raw = os.getenv("ALLOWED_LOG_ROOTS", "/app/test_logs,./test_logs")
    allowed_roots = [
        Path(item.strip()).expanduser().resolve()
        for item in roots_raw.split(",")
        if item.strip()
    ]

    candidate = Path(file_path).expanduser().resolve()
    if not any(candidate == root or root in candidate.parents for root in allowed_roots):
        raise HTTPException(
            status_code=400,
            detail=(
                "file_path is outside ALLOWED_LOG_ROOTS. "
                "Configure ALLOWED_LOG_ROOTS to permit additional log directories."
            ),
        )

    if not candidate.is_file():
        raise HTTPException(status_code=400, detail="Log file does not exist.")

    max_bytes = int(os.getenv("MAX_LOG_FILE_BYTES", str(10 * 1024 * 1024)))
    if candidate.stat().st_size > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Log file exceeds MAX_LOG_FILE_BYTES ({max_bytes} bytes).",
        )

    return str(candidate)


# ─── POST /analyze ─────────────────────────────────────────────────────────
@app.post("/analyze", status_code=202)
async def analyze(request: AnalyzeRequest, background_tasks: BackgroundTasks):
    """
    Ingest a log file path or JSON alert body, run the full pipeline,
    return case_id + priority + report_url.

    Processing is async — returns 202 immediately with a case_id.
    Poll GET /report/{case_id} for the PDF when ready.
    """
    from api.pipeline import run_pipeline_background
    import uuid

    if request.file_path:
        request.file_path = _validate_log_file_path(request.file_path)

    case_id = str(uuid.uuid4())
    background_tasks.add_task(run_pipeline_background, case_id, request)
    log.info("analyze_accepted", case_id=case_id)
    return {
        "case_id":    case_id,
        "status":     "processing",
        "report_url": f"/report/{case_id}",
    }


# ─── GET /report/{case_id} ─────────────────────────────────────────────────
@app.get("/report/{case_id}")
async def get_report(case_id: str):
    """Return the PDF report for a given case_id, or 404 if not ready."""
    from db.session import get_session
    from db.models import ReportRecord

    session = get_session()
    try:
        rec = session.query(ReportRecord).filter(ReportRecord.case_id == case_id).first()
    finally:
        session.close()

    if not rec:
        raise HTTPException(status_code=404, detail="Report not found or still processing.")

    pdf_path = Path(rec.pdf_path or "")
    if pdf_path.exists() and pdf_path.suffix == ".pdf":
        return FileResponse(str(pdf_path), media_type="application/pdf",
                            filename=pdf_path.name)
    if pdf_path.with_suffix(".html").exists():
        return FileResponse(str(pdf_path.with_suffix(".html")), media_type="text/html")

    return JSONResponse(content=rec.to_dict())


# ─── GET /health ───────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    """Check status of all dependencies."""
    import httpx

    status: dict = {"status": "ok", "components": {}}

    # Elastic
    try:
        r = httpx.get(os.getenv("ELASTIC_URL", "http://localhost:9200"), timeout=2)
        status["components"]["elastic"] = "ok" if r.status_code == 200 else f"http_{r.status_code}"
    except Exception as e:
        status["components"]["elastic"] = f"unreachable: {e}"

    # IDS API
    try:
        r = httpx.get(f"{os.getenv('IDS_API_URL','http://localhost:8001')}/health", timeout=2)
        status["components"]["ids_api"] = "ok" if r.status_code == 200 else f"http_{r.status_code}"
    except Exception as e:
        status["components"]["ids_api"] = f"unreachable: {e}"

    # DB
    try:
        from db.session import get_session
        s = get_session(); s.execute(__import__("sqlalchemy").text("SELECT 1")); s.close()
        status["components"]["database"] = "ok"
    except Exception as e:
        status["components"]["database"] = f"error: {e}"

    # OpenRouter API (lightweight probe — no token spend)
    openrouter_key = os.getenv("OPENROUTER_API_KEY", "")
    status["components"]["openrouter_api"] = (
        "key_configured"
        if openrouter_key and openrouter_key != "sk-or-v1-REPLACE_ME"
        else "missing_key"
    )

    expected = {
        "elastic": "ok",
        "ids_api": "ok",
        "database": "ok",
        "openrouter_api": "key_configured",
    }
    if any(
        status["components"].get(name) != value
        for name, value in expected.items()
    ):
        status["status"] = "degraded"

    return status
