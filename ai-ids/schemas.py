"""Pydantic schemas for IDS API request/response validation."""

from typing import List
from pydantic import BaseModel, Field, field_validator


# ── 41 NSL-KDD features (after preprocessing, top 20 selected) ───────────────
# API accepts the 20 selected features in order
FEATURE_NAMES = [
    "service", "flag", "hot", "logged_in", "root_shell",
    "is_guest_login", "count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_srv_rerror_rate",
]

LABEL_NAMES = {0: "Normal", 1: "DoS", 2: "Probe", 3: "R2L", 4: "U2R"}


class NetworkFeatures(BaseModel):
    """20 selected NSL-KDD features for a single network flow."""
    logged_in:                    float = Field(..., ge=0, le=1)
    dst_host_serror_rate:         float = Field(..., ge=0, le=1)
    dst_host_srv_serror_rate:     float = Field(..., ge=0, le=1)
    srv_serror_rate:              float = Field(..., ge=0, le=1)
    serror_rate:                  float = Field(..., ge=0, le=1)
    same_srv_rate:                float = Field(..., ge=0, le=1)
    dst_host_srv_count:           float = Field(..., ge=0, le=255)
    root_shell:                   float = Field(..., ge=0, le=1)
    dst_host_same_srv_rate:       float = Field(..., ge=0, le=1)
    dst_host_count:               float = Field(..., ge=0, le=255)
    flag:                         float = Field(..., ge=0, le=20)
    dst_host_diff_srv_rate:       float = Field(..., ge=0, le=1)
    count:                        float = Field(..., ge=0, le=512)
    dst_host_same_src_port_rate:  float = Field(..., ge=0, le=1)
    service:                      float = Field(..., ge=0, le=70)
    is_guest_login:               float = Field(..., ge=0, le=1)
    hot:                          float = Field(..., ge=0, le=100)
    rerror_rate:                  float = Field(..., ge=0, le=1)
    dst_host_srv_rerror_rate:     float = Field(..., ge=0, le=1)
    srv_rerror_rate:              float = Field(..., ge=0, le=1)

    def to_array(self):
        import numpy as np
        return np.array([[getattr(self, f) for f in FEATURE_NAMES]], dtype=np.float32)


class PredictResponse(BaseModel):
    predicted_class:       str
    class_id:              int
    confidence:            float
    top3_alternatives:     List[dict]


class BatchPredictRequest(BaseModel):
    samples: List[NetworkFeatures] = Field(..., max_length=500)

    @field_validator("samples")
    @classmethod
    def at_least_one(cls, v):
        if len(v) == 0:
            raise ValueError("samples list must not be empty")
        return v


class BatchPredictResponse(BaseModel):
    count:   int
    results: List[PredictResponse]


class HealthResponse(BaseModel):
    status:        str
    model_version: str
    uptime_seconds: float
    model_name:    str


# ── /classify endpoint schemas (used by AI Security Agent) ───────────────────
class ClassifyRequest(BaseModel):
    """
    Called by the AI Security Agent's query_ids tool.
    source_ip: attacker IP seen in the incident cluster.
    incident_id: optional trace ID for logging.
    minutes_back: how far back in Redis alerts to look.
    """
    source_ip:   str
    incident_id: str  = ""
    minutes_back: int = 60


class ClassifyResponse(BaseModel):
    """
    Response consumed by the Agent's query_ids tool.
    Mirrors the format the tool expects: {host, predicted_class, confidence}.
    """
    host:            str
    predicted_class: str
    confidence:      float
    attack_detail:   str = ""   # extra: top-3 classes summary
    source:          str = ""   # 'redis_alert' | 'no_live_ids_evidence' | 'unreachable'
