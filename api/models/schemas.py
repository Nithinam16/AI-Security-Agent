"""Pydantic request/response models for FastAPI."""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, model_validator


SourceType = Literal["syslog", "winevent_json", "winevent_evtx", "elastic", "json"]


class AnalyzeRequest(BaseModel):
    """Body for POST /analyze."""

    source_type: SourceType = Field(
        ...,
        description="Input adapter to use.",
        examples=["syslog"],
    )
    file_path: Optional[str] = Field(
        None,
        description=(
            "Path inside the agent runtime. File access is restricted to "
            "ALLOWED_LOG_ROOTS."
        ),
    )
    raw_events: Optional[list[dict[str, Any]]] = Field(
        None,
        description="Inline events for json or winevent_json sources.",
        min_length=1,
        max_length=500,
    )
    minutes_back: int = Field(
        60,
        ge=1,
        le=10080,
        description="For elastic/IDS lookups: how far back to look.",
    )
    correlation_window_sec: int = Field(
        300,
        ge=1,
        le=86400,
        description="Sliding correlation window in seconds.",
    )

    @model_validator(mode="after")
    def validate_input_mode(self):
        if self.file_path and self.raw_events:
            raise ValueError("Provide either file_path or raw_events, not both.")

        if self.raw_events is not None and self.source_type not in {
            "json",
            "winevent_json",
        }:
            raise ValueError(
                "raw_events is supported only for json or winevent_json."
            )

        if self.source_type == "elastic":
            if self.file_path or self.raw_events:
                raise ValueError(
                    "elastic source reads from ELASTIC_URL and does not accept "
                    "file_path/raw_events."
                )
        elif not self.file_path and self.raw_events is None:
            raise ValueError(
                f"source_type='{self.source_type}' requires file_path or raw_events."
            )

        return self


class WebhookPayload(BaseModel):
    """Body for POST /webhook/elastic (Kibana alert format)."""

    alert_id: Optional[str] = None
    alert_name: Optional[str] = None
    severity: Optional[str] = None
    rule_name: Optional[str] = None
    hits: Optional[list[dict[str, Any]]] = None
    context: Optional[dict[str, Any]] = None


class ReportResponse(BaseModel):
    case_id: str
    incident_id: Optional[str]
    priority: Optional[str]
    generated_at: Optional[str]
    pdf_path: Optional[str]
    requires_human_review: bool
    analyst_reviewed: bool


class TimelineEntry(BaseModel):
    timestamp: str
    event: str
    source_ip: Optional[str] = None
    host: Optional[str] = None


class IOCEntry(BaseModel):
    type: Literal["ip", "domain", "hash", "user", "file_path"]
    value: str
    frequency: int = Field(ge=0)


class MitreAttackEntry(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str
    confidence: float = Field(ge=0.0, le=1.0)
    low_confidence: Optional[bool] = None


class IDSClassificationEntry(BaseModel):
    host: str
    predicted_class: str
    confidence: float = Field(ge=0.0, le=1.0)


class ReportAnalysis(BaseModel):
    case_id: str
    generated_at: str
    priority: Literal["P0", "P1", "P2", "P3"]
    requires_human_review: bool
    executive_summary: str
    attack_timeline: list[TimelineEntry]
    iocs: list[IOCEntry]
    mitre_attack: list[MitreAttackEntry]
    ids_classifications: list[IDSClassificationEntry]
    severity_reasoning: str
    recommendations: list[str]
