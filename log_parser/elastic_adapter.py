"""
P1-T4 — Elastic SIEM adapter.
Polls Elastic _search API with time-range query, transforms hits → ECS NormalisedEvent.
Acceptance: pulls 100 events from SOC lab Elastic in <2s.
"""
from __future__ import annotations
import os
from datetime import datetime, timezone, timedelta
from typing import Any
import structlog
from log_parser.normaliser import NormalisedEvent, map_severity

log = structlog.get_logger(__name__)

# ---------- helpers ----------
def _parse_ts(ts: str | None) -> datetime:
    try:
        return datetime.fromisoformat((ts or "").replace("Z", "+00:00"))
    except Exception:
        return datetime.now(tz=timezone.utc)

def _hit_to_event(hit: dict[str, Any]) -> NormalisedEvent | None:
    src = hit.get("_source", {})
    agent_ev  = src.get("event") or {}
    agent_src = src.get("source") or {}
    agent_dst = src.get("destination") or {}
    agent_usr = src.get("user") or {}
    agent_hst = src.get("host") or {}
    winlog    = src.get("winlog") or {}

    ts       = _parse_ts(src.get("@timestamp"))
    src_ip   = agent_src.get("ip")
    dst_ip   = agent_dst.get("ip")
    src_port = agent_src.get("port")
    dst_port = agent_dst.get("port")
    user     = agent_usr.get("name") or winlog.get("event_data", {}).get("TargetUserName")
    host     = agent_hst.get("name") or agent_hst.get("hostname")
    category = agent_ev.get("category") or ["unknown"]
    if isinstance(category, str):
        category = [category]
    ev_type  = agent_ev.get("action") or category[0]
    sev_raw  = agent_ev.get("severity") or src.get("log", {}).get("level")
    severity = map_severity(sev_raw)
    raw_msg  = src.get("message") or str(src)[:2000]

    try:
        return NormalisedEvent(
            timestamp=ts,
            source_ip=src_ip,
            dest_ip=dst_ip,
            source_port=int(src_port) if src_port else None,
            dest_port=int(dst_port) if dst_port else None,
            user=user,
            host=host,
            event_type=ev_type,
            severity=severity,
            raw_message=raw_msg,
            source_format="elastic",
            extra={"elastic_id": hit.get("_id"), "index": hit.get("_index")},
        )
    except Exception as exc:
        log.warning("elastic_hit_error", id=hit.get("_id"), error=str(exc))
        return None

# ---------- public API ----------
def fetch_events(
    *,
    elastic_url: str | None = None,
    api_key: str | None = None,
    index: str = "ai-security-agent-*,logs-*,filebeat-*,winlogbeat-*",
    minutes_back: int = 60,
    size: int = 500,
    query_extra: dict | None = None,
) -> list[NormalisedEvent]:
    """
    Fetch events from Elastic via REST API.

    Args:
        elastic_url:  Base URL e.g. http://localhost:9200. Falls back to ELASTIC_URL env.
        api_key:      Base64 API key. Falls back to ELASTIC_API_KEY env.
        index:        Comma-separated index pattern.
        minutes_back: How far back to look from now.
        size:         Max events to return.
        query_extra:  Optional additional Elastic query clauses merged into bool.filter.
    """
    try:
        from elasticsearch import Elasticsearch
    except ImportError:
        log.error("elasticsearch_not_installed", hint="pip install elasticsearch")
        return []

    url     = elastic_url or os.getenv("ELASTIC_URL", "http://localhost:9200")
    api_key = api_key or os.getenv("ELASTIC_API_KEY", "")
    if api_key == "REPLACE_ME_BASE64_KEY":
        api_key = ""

    client_kwargs = {"request_timeout": 10}
    if api_key:
        client_kwargs["api_key"] = api_key
    client = Elasticsearch(url, **client_kwargs)

    now   = datetime.now(tz=timezone.utc)
    since = now - timedelta(minutes=minutes_back)

    must_filters: list[dict] = [
        {"range": {"@timestamp": {"gte": since.isoformat(), "lte": now.isoformat()}}}
    ]
    if query_extra:
        must_filters.append(query_extra)

    body = {
        "query": {"bool": {"filter": must_filters}},
        "sort":  [{"@timestamp": {"order": "desc"}}],
        "size":  size,
    }

    try:
        resp = client.search(index=index, body=body)
    except Exception as exc:
        log.error("elastic_search_failed", error=str(exc))
        return []

    hits   = resp["hits"]["hits"]
    events = [e for h in hits if (e := _hit_to_event(h))]
    log.info("elastic_events_fetched", count=len(events), index=index, minutes_back=minutes_back)
    return events


def fetch_by_incident_ids(
    incident_ids: list[str],
    *,
    elastic_url: str | None = None,
    api_key: str | None = None,
    index: str = "ai-security-agent-*,logs-*,filebeat-*,winlogbeat-*",
) -> list[NormalisedEvent]:
    """Fetch events that carry one of the given incident_id tags."""
    return fetch_events(
        elastic_url=elastic_url,
        api_key=api_key,
        index=index,
        query_extra={"terms": {"tags": incident_ids}},
        size=1000,
    )
