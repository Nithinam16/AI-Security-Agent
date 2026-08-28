"""
COR-T1 + COR-T3 — Sliding time-window correlator + deduplication.

Groups normalised events into incident clusters using a configurable
sliding window. Assigns UUID incident_id to each cluster. Deduplicates
identical event fingerprints within 30 s.

Acceptance:
    COR-T1: 100 failed logins in 3 min → 1 incident cluster
    COR-T3: Duplicate syslog lines → 1 event with dedup_count=N
"""
from __future__ import annotations
import hashlib, os, uuid
from datetime import datetime, timezone, timedelta
from typing import Any

import structlog
from log_parser.normaliser import NormalisedEvent
from db.session import get_session
from db.models import EventRecord, IncidentRecord

log = structlog.get_logger(__name__)

WINDOW_SEC = int(os.getenv("CORRELATION_WINDOW_SEC", "300"))  # 5 min default
DEDUP_SEC  = 30


# ─── fingerprint ────────────────────────────────────────────────────────────

def _fingerprint(ev: NormalisedEvent, incident_id: str = "") -> str:
    """Fingerprint used to deduplicate events within one incident."""
    bucket = int(ev.timestamp.timestamp() // DEDUP_SEC) * DEDUP_SEC
    raw = (
        f"{incident_id}|{bucket}|{ev.source_ip}|{ev.event_type}|"
        f"{ev.host}|{ev.raw_message}"
    )
    return hashlib.sha256(raw.encode()).hexdigest()


# ─── persist helpers ─────────────────────────────────────────────────────────

def _upsert_event(session, ev: NormalisedEvent, incident_id: str) -> EventRecord:
    fp = _fingerprint(ev, incident_id)
    existing = session.query(EventRecord).filter(
        EventRecord.event_id == fp
    ).first()

    if existing:
        existing.dedup_count = (existing.dedup_count or 1) + 1
        return existing

    rec = EventRecord(
        event_id    = fp,
        incident_id = incident_id,
        timestamp   = ev.timestamp,
        source_ip   = ev.source_ip,
        dest_ip     = ev.dest_ip,
        source_port = ev.source_port,
        dest_port   = ev.dest_port,
        user        = ev.user,
        host        = ev.host,
        event_type  = ev.event_type,
        severity    = ev.severity,
        raw_message = ev.raw_message,
        source_format = ev.source_format,
        extra       = ev.extra,
    )
    session.add(rec)
    session.flush()
    return rec


def _create_incident(session, incident_id: str, events: list[NormalisedEvent]) -> IncidentRecord:
    ts_list = [e.timestamp for e in events]
    inc = IncidentRecord(
        incident_id = incident_id,
        first_seen  = min(ts_list),
        last_seen   = max(ts_list),
        event_count = len(events),
        source_ips  = list({e.source_ip for e in events if e.source_ip}),
        hosts       = list({e.host for e in events if e.host}),
        event_types = list({e.event_type for e in events if e.event_type}),
    )
    session.add(inc)
    return inc


# ─── public API ──────────────────────────────────────────────────────────────

def correlate(
    events: list[NormalisedEvent],
    window_sec: int = WINDOW_SEC,
) -> list[str]:
    """
    Group events into incident clusters by sliding time window.
    Persists all events + incidents to DB.
    Returns list of incident_id strings (one per cluster).
    """
    if not events:
        return []

    # Sort chronologically
    sorted_evs = sorted(events, key=lambda e: e.timestamp)

    # Build clusters via sliding window
    clusters: list[list[NormalisedEvent]] = []
    current: list[NormalisedEvent] = [sorted_evs[0]]
    window = timedelta(seconds=window_sec)

    for ev in sorted_evs[1:]:
        if ev.timestamp - current[-1].timestamp <= window:
            current.append(ev)
        else:
            clusters.append(current)
            current = [ev]
    clusters.append(current)

    incident_ids: list[str] = []
    session = get_session()
    try:
        for cluster in clusters:
            inc_id = str(uuid.uuid4())
            _create_incident(session, inc_id, cluster)
            for ev in cluster:
                _upsert_event(session, ev, inc_id)
            incident_ids.append(inc_id)

        session.commit()
        log.info("correlate_done", clusters=len(clusters), events=len(events))
    except Exception as exc:
        session.rollback()
        log.error("correlate_error", error=str(exc))
        raise
    finally:
        session.close()

    return incident_ids
