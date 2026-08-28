"""
P4-T2 — SIEM webhook receiver.
POST /webhook/elastic — accepts Kibana alert → auto-triggers analyze pipeline async.
Returns 202 immediately.
"""
from __future__ import annotations
import uuid
import structlog
from fastapi import APIRouter, BackgroundTasks, HTTPException
from fastapi.responses import JSONResponse

from api.models.schemas import WebhookPayload

log = structlog.get_logger(__name__)
router = APIRouter()


@router.post("/elastic", status_code=202)
async def elastic_webhook(payload: WebhookPayload, background_tasks: BackgroundTasks):
    """
    Receive Kibana alert webhook → convert to AnalyzeRequest → run pipeline async.
    Returns 202 + case_id immediately. Report available at GET /report/{case_id}.
    """
    from api.pipeline import run_pipeline_background
    from api.models.schemas import AnalyzeRequest

    case_id = str(uuid.uuid4())

    # Convert Kibana hits → inline events
    raw_events = payload.hits or []
    if not raw_events:
        raise HTTPException(
            status_code=400,
            detail="Webhook payload must include at least one event in hits.",
        )

    req = AnalyzeRequest(
        source_type="json",
        raw_events=raw_events,
    )

    background_tasks.add_task(run_pipeline_background, case_id, req)
    log.info("webhook_received", case_id=case_id, alert=payload.alert_name, hits=len(raw_events))

    return JSONResponse(status_code=202, content={
        "case_id":    case_id,
        "status":     "accepted",
        "report_url": f"/report/{case_id}",
        "message":    "Pipeline triggered. Report will be available at report_url when complete.",
    })
