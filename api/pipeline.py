"""
Background pipeline runner — called by FastAPI background tasks.
Wires: Ingest → Correlate → Agent → Reporter → DB.
"""
from __future__ import annotations

import structlog

from api.models.schemas import AnalyzeRequest

log = structlog.get_logger(__name__)


def run_pipeline_background(case_id: str, request: AnalyzeRequest) -> None:
    """Full pipeline: ingest → correlate → agent → PDF → DB."""
    try:
        from log_parser import ingest
        from correlator.time_window import correlate
        from agent.agent_runner import analyse_incident
        from reporter.pdf_generator import generate_and_save

        log.info("pipeline_start", case_id=case_id, source=request.source_type)

        # 1 — Ingest
        if request.raw_events is not None:
            events = ingest(
                request.source_type,
                docs=request.raw_events,
            )
        elif request.file_path:
            events = ingest(request.source_type, path=request.file_path)
        else:
            events = ingest(
                "elastic",
                minutes_back=request.minutes_back,
            )

        if not events:
            log.warning("pipeline_no_events", case_id=case_id)
            return

        # 2 — Correlate
        incident_ids = correlate(
            events,
            window_sec=request.correlation_window_sec,
        )

        if not incident_ids:
            log.warning("pipeline_no_clusters", case_id=case_id)
            return

        if len(incident_ids) > 1:
            from correlator.chain_detector import merge_clusters_by_graph
            incident_ids = merge_clusters_by_graph(incident_ids)

        # Analyse first (highest-priority) cluster
        incident_id = incident_ids[0]

        # 3 — Agent
        analysis = analyse_incident(incident_id, case_id=case_id)
        analysis["incident_id"] = incident_id

        # 4 — Report
        generate_and_save(analysis)

        log.info(
            "pipeline_done",
            case_id=case_id,
            priority=analysis.get("priority"),
        )

    except Exception as exc:
        log.error(
            "pipeline_error",
            case_id=case_id,
            error=str(exc),
        )
