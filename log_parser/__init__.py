"""
P1-T5 — Ingestion dispatcher.

Single entry point: route source_type → correct adapter → list[NormalisedEvent].
Bad source_type raises clear ValueError.
"""
from __future__ import annotations
from typing import Any
import structlog
from log_parser.normaliser import NormalisedEvent

log = structlog.get_logger(__name__)

SUPPORTED_SOURCES = ("syslog", "winevent_json", "winevent_evtx", "elastic", "json")


def ingest(
    source_type: str,
    *,
    # file-based sources
    path: str | None = None,
    # raw data sources
    lines: list[str] | None = None,
    docs: list[dict[str, Any]] | None = None,
    # elastic-specific
    elastic_url: str | None = None,
    api_key: str | None = None,
    index: str = "ai-security-agent-*,logs-*,filebeat-*,winlogbeat-*",
    minutes_back: int = 60,
    size: int = 500,
) -> list[NormalisedEvent]:
    """
    Dispatch ingestion to the correct adapter.

    source_type options:
        "syslog"        — parse file at `path`, or `lines` list
        "winevent_json" — parse Winlogbeat JSON file at `path`, or `docs` list
        "winevent_evtx" — parse binary EVTX file at `path`
        "elastic"       — poll Elastic REST API
        "json"          — parse generic ECS-formatted newline-JSON file at `path`

    Raises:
        ValueError: if source_type is not in SUPPORTED_SOURCES
        FileNotFoundError: if path is required but not provided
    """
    source_type = source_type.lower().strip()

    if source_type not in SUPPORTED_SOURCES:
        raise ValueError(
            f"Unknown source_type '{source_type}'. "
            f"Supported: {SUPPORTED_SOURCES}"
        )

    events: list[NormalisedEvent] = []

    if source_type == "syslog":
        from log_parser import syslog as syslog_mod
        if lines is not None:
            events = syslog_mod.parse_lines(lines)
        elif path:
            events = syslog_mod.parse_file(path)
        else:
            raise FileNotFoundError("source_type='syslog' requires 'path' or 'lines'")

    elif source_type == "winevent_json":
        from log_parser import winevent as we
        if docs is not None:
            events = [e for d in docs if (e := we.parse_json_doc(d))]
        elif path:
            events = we.parse_json_file(path)
        else:
            raise FileNotFoundError("source_type='winevent_json' requires 'path' or 'docs'")

    elif source_type == "winevent_evtx":
        from log_parser import winevent as we
        if not path:
            raise FileNotFoundError("source_type='winevent_evtx' requires 'path'")
        events = we.parse_evtx_file(path)

    elif source_type == "elastic":
        from log_parser import elastic_adapter as ea
        events = ea.fetch_events(
            elastic_url=elastic_url,
            api_key=api_key,
            index=index,
            minutes_back=minutes_back,
            size=size,
        )

    elif source_type == "json":
        # Generic ECS-formatted newline JSON file
        import json as _json
        from log_parser.normaliser import validate_events
        if docs is not None:
            elastic_hits = [d for d in docs if isinstance(d, dict) and "_source" in d]
            plain_docs = [d for d in docs if isinstance(d, dict) and "_source" not in d]
            events = validate_events(plain_docs)
            if elastic_hits:
                from log_parser.elastic_adapter import _hit_to_event
                events.extend(e for h in elastic_hits if (e := _hit_to_event(h)))
            log.info("ingestion_complete", source_type=source_type, events=len(events))
            return events
        elif path:
            raw_docs = []
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw_docs.append(_json.loads(line))
                    except _json.JSONDecodeError:
                        pass
        else:
            raise FileNotFoundError("source_type='json' requires 'path'")
        events = validate_events(raw_docs)

    log.info("ingestion_complete", source_type=source_type, events=len(events))
    return events
