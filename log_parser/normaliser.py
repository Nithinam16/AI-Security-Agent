"""
P1-T1 — Unified ECS-aligned JSON schema + normaliser.

All log adapters output a NormalisedEvent dict validated here before any
downstream processing.  Fields follow Elastic Common Schema (ECS) naming
where possible to allow direct forwarding into an existing Elastic stack.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

SourceFormat = Literal["syslog", "winevent", "elastic", "json", "unknown"]
SeverityLevel = Literal["critical", "high", "medium", "low", "info", "unknown"]


class NormalisedEvent(BaseModel):
    """
    Single normalised security event.  Every adapter must return a list of
    these.  Fields that cannot be extracted are left as None.
    """

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    source_port: Optional[int] = None
    dest_port: Optional[int] = None
    user: Optional[str] = None
    host: Optional[str] = None
    event_type: Optional[str] = None   # e.g. "failed_logon", "process_create"
    severity: SeverityLevel = "unknown"
    raw_message: str = ""
    source_format: SourceFormat = "unknown"
    tags: list[str] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp", mode="before")
    @classmethod
    def ensure_tz(cls, v: Any) -> datetime:
        """Ensure timestamp is always UTC-aware."""
        if isinstance(v, str):
            v = datetime.fromisoformat(v)
        if isinstance(v, datetime) and v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serialisable dict (ISO timestamps)."""
        d = self.model_dump()
        d["timestamp"] = self.timestamp.isoformat()
        return d


# ---------------------------------------------------------------------------
# ECS field mapping reference  (docs/ecs_schema.json mirror)
# ---------------------------------------------------------------------------

ECS_FIELD_MAP: dict[str, str] = {
    # NormalisedEvent field  →  ECS field name
    "event_id":      "@metadata.event_id",
    "timestamp":     "@timestamp",
    "source_ip":     "source.ip",
    "dest_ip":       "destination.ip",
    "source_port":   "source.port",
    "dest_port":     "destination.port",
    "user":          "user.name",
    "host":          "host.name",
    "event_type":    "event.action",
    "severity":      "event.severity",
    "raw_message":   "message",
    "source_format": "event.dataset",
}


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

def map_severity(raw: str | int | None) -> SeverityLevel:
    """
    Map various vendor severity strings/numbers to our normalised scale.
    """
    if raw is None:
        return "unknown"
    s = str(raw).lower().strip()
    if s in ("0", "emergency", "emerg", "critical", "crit", "fatal"):
        return "critical"
    if s in ("1", "alert", "2", "high"):
        return "high"
    if s in ("3", "error", "err", "4", "warning", "warn", "medium"):
        return "medium"
    if s in ("5", "notice", "6", "info", "informational", "low"):
        return "low"
    if s in ("7", "debug", "verbose"):
        return "info"
    return "unknown"


# ---------------------------------------------------------------------------
# Validate a list of raw dicts → NormalisedEvent (used by dispatcher)
# ---------------------------------------------------------------------------

def validate_events(raw_events: list[dict[str, Any]]) -> list[NormalisedEvent]:
    """
    Validate and coerce a list of raw event dicts into NormalisedEvent objects.
    Invalid events are logged and skipped (not raised) to ensure pipeline
    resilience against partial bad input.
    """
    import structlog
    log = structlog.get_logger(__name__)

    out: list[NormalisedEvent] = []
    for i, ev in enumerate(raw_events):
        try:
            out.append(NormalisedEvent(**ev))
        except Exception as exc:  # noqa: BLE001
            log.warning("event_validation_failed", index=i, error=str(exc))
    return out
