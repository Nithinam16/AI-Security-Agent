"""
FastAPI IDS Service — main.py
Endpoints:
  POST /predict          — single flow classification
  POST /predict/batch    — bulk (up to 500 samples)
  GET  /health           — liveness + model version + uptime
  GET  /metrics          — Prometheus-compatible text metrics

Run:
  uvicorn main:app --host 0.0.0.0 --port 8000
"""

import time
from contextlib import asynccontextmanager
from typing import Any, Optional
import os

import numpy as np
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse

import model_loader
from schemas import (
    BatchPredictRequest, BatchPredictResponse,
    ClassifyRequest, ClassifyResponse,
    HealthResponse, NetworkFeatures, PredictResponse,
    LABEL_NAMES,
)

# ── Prometheus-style counters (in-memory, no external deps) ──────────────────
_stats = {
    "requests_total":       0,
    "predict_total":        0,
    "predict_batch_total":  0,
    "errors_total":         0,
    "latency_sum_ms":       0.0,
    "latency_count":        0,
    "class_counts":         {0: 0, 1: 0, 2: 0, 3: 0, 4: 0},
}
_start_time = time.time()


# ── Lifespan: load ONNX model before serving ─────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    model_loader.load_model()
    yield


app = FastAPI(
    title="AI-Powered IDS API",
    description="ML-based Intrusion Detection System — NSL-KDD XGBoost classifier via ONNX",
    version="1.0.0",
    lifespan=lifespan,
)


# ── Middleware: count requests + track latency ────────────────────────────────
@app.middleware("http")
async def track_requests(request: Request, call_next):
    _stats["requests_total"] += 1
    t0 = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    _stats["latency_sum_ms"]  += elapsed_ms
    _stats["latency_count"]   += 1
    return response


# ── POST /predict ─────────────────────────────────────────────────────────────
@app.post("/predict", response_model=PredictResponse, tags=["inference"])
async def predict(features: NetworkFeatures):
    """
    Classify a single network flow into: Normal, DoS, Probe, R2L, or U2R.
    Returns predicted class, confidence score, and top-3 class probabilities.
    """
    try:
        arr    = features.to_array()
        result = model_loader.predict_single(arr)
        _stats["predict_total"] += 1
        _stats["class_counts"][result["class_id"]] += 1
        return PredictResponse(**result)
    except Exception as e:
        _stats["errors_total"] += 1
        raise HTTPException(status_code=500, detail=str(e))


# ── POST /predict/batch ───────────────────────────────────────────────────────
@app.post("/predict/batch", response_model=BatchPredictResponse, tags=["inference"])
async def predict_batch(request: BatchPredictRequest):
    """
    Classify up to 500 network flows in one call.
    Returns list of predictions with class + confidence for each sample.
    """
    try:
        from schemas import FEATURE_NAMES
        arr = np.array(
            [[getattr(s, f) for f in FEATURE_NAMES] for s in request.samples],
            dtype=np.float32
        )
        results = model_loader.predict_batch(arr)
        _stats["predict_batch_total"] += 1
        for r in results:
            _stats["class_counts"][r["class_id"]] += 1
        return BatchPredictResponse(
            count=len(results),
            results=[PredictResponse(**r) for r in results]
        )
    except Exception as e:
        _stats["errors_total"] += 1
        raise HTTPException(status_code=500, detail=str(e))


# ── GET /health ───────────────────────────────────────────────────────────────
@app.get("/health", response_model=HealthResponse, tags=["ops"])
async def health():
    """Liveness check — returns model version and uptime."""
    return HealthResponse(
        status="ok",
        model_version=model_loader.get_model_version(),
        uptime_seconds=round(time.time() - _start_time, 2),
        model_name=model_loader.get_model_name(),
    )


# ── GET /metrics ──────────────────────────────────────────────────────────────
@app.get("/metrics", response_class=PlainTextResponse, tags=["ops"])
async def metrics():
    """Prometheus-compatible text metrics endpoint."""
    from schemas import LABEL_NAMES
    avg_lat = (
        _stats["latency_sum_ms"] / _stats["latency_count"]
        if _stats["latency_count"] > 0 else 0
    )
    lines = [
        "# HELP ids_requests_total Total HTTP requests",
        "# TYPE ids_requests_total counter",
        f'ids_requests_total {_stats["requests_total"]}',
        "",
        "# HELP ids_predict_total Total single predictions",
        "# TYPE ids_predict_total counter",
        f'ids_predict_total {_stats["predict_total"]}',
        "",
        "# HELP ids_predict_batch_total Total batch prediction calls",
        "# TYPE ids_predict_batch_total counter",
        f'ids_predict_batch_total {_stats["predict_batch_total"]}',
        "",
        "# HELP ids_errors_total Total errors",
        "# TYPE ids_errors_total counter",
        f'ids_errors_total {_stats["errors_total"]}',
        "",
        "# HELP ids_latency_avg_ms Average request latency (ms)",
        "# TYPE ids_latency_avg_ms gauge",
        f"ids_latency_avg_ms {avg_lat:.3f}",
        "",
        "# HELP ids_class_predictions_total Predictions per attack class",
        "# TYPE ids_class_predictions_total counter",
    ]
    for class_id, count in _stats["class_counts"].items():
        label = LABEL_NAMES[class_id]
        lines.append(f'ids_class_predictions_total{{class="{label}"}} {count}')

    return "\n".join(lines) + "\n"
# ─── POST /classify (called by AI Security Agent) ───────────────────────────
@app.post("/classify", response_model=ClassifyResponse, tags=["agent-bridge"])
async def classify(req: ClassifyRequest):
    """
    Bridge endpoint for the AI Security Agent's query_ids tool.

    This endpoint only returns a positive IDS classification when there is
    live Suricata/Redis evidence for the requested source IP. It deliberately
    does not run the ML model against fabricated/default feature vectors.

    For ML inference, callers must use /predict or /predict/batch and supply
    real network-flow features.
    """
    import time as _time

    ip = req.source_ip
    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")

    try:
        import redis as _redis

        r = _redis.from_url(redis_url, socket_connect_timeout=1)
        r.ping()

        cutoff_ms = int((_time.time() - req.minutes_back * 60) * 1000)
        entries = r.xrange("ids:alerts", min=f"{cutoff_ms}-0", max="+")

        best_entry = None
        best_conf = 0.0

        for _, fields in entries:
            src = fields.get(b"src_ip") or fields.get("src_ip", b"")
            if isinstance(src, bytes):
                src = src.decode()
            if src != ip:
                continue

            attack_type = (
                fields.get(b"attack_type")
                or fields.get("attack_type", b"Normal")
            )
            if isinstance(attack_type, bytes):
                attack_type = attack_type.decode()

            conf_raw = fields.get(b"confidence") or fields.get("confidence", b"0")
            if isinstance(conf_raw, bytes):
                conf_raw = conf_raw.decode()

            try:
                confidence = float(conf_raw)
            except (TypeError, ValueError):
                confidence = 0.0

            if confidence > best_conf:
                best_conf = confidence
                best_entry = attack_type

        if best_entry and best_entry != "Normal":
            _stats["predict_total"] += 1
            return ClassifyResponse(
                host=ip,
                predicted_class=best_entry,
                confidence=best_conf,
                attack_detail=(
                    f"Live IDS Redis alert: {best_entry} ({best_conf:.2%})"
                ),
                source="redis_alert",
            )

        return ClassifyResponse(
            host=ip,
            predicted_class="unknown",
            confidence=0.0,
            attack_detail=(
                "No live IDS alert matched this IP. ML inference was not run "
                "because no network-flow feature vector was supplied."
            ),
            source="no_live_ids_evidence",
        )

    except Exception as exc:
        return ClassifyResponse(
            host=ip,
            predicted_class="unknown",
            confidence=0.0,
            attack_detail=f"IDS alert stream unavailable: {exc}",
            source="unreachable",
        )
