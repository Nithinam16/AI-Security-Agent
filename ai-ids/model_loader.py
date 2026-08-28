"""ONNX model loader — loads ids_model.onnx at startup."""

import pickle
from pathlib import Path
from typing import Optional

import numpy as np

_session = None
_meta    = None
_in_name = None


def load_model(onnx_path: str = "models/ids_model.onnx", pkl_path: str = "models/best_model.pkl"):
    global _session, _meta, _in_name
    import onnxruntime as rt

    if not Path(onnx_path).exists():
        raise FileNotFoundError(f"ONNX model not found: {onnx_path}. Run eval_report.py first.")

    opts = rt.SessionOptions()
    opts.intra_op_num_threads = 2
    _session = rt.InferenceSession(onnx_path, sess_options=opts)
    _in_name = _session.get_inputs()[0].name

    with open(pkl_path, "rb") as f:
        _meta = pickle.load(f)

    print(f"[model_loader] ONNX loaded: {onnx_path}")
    print(f"[model_loader] Model name : {_meta.get('model_name', 'unknown')}")
    print(f"[model_loader] Features   : {len(_meta.get('selected_features', []))}")


def predict_single(features: np.ndarray) -> dict:
    """Run one prediction. features shape: (1, n_features) float32."""
    raw    = _session.run(None, {_in_name: features})
    probs  = raw[1][0]          # shape (5,) — one prob per class
    class_id   = int(np.argmax(probs))
    confidence = float(probs[class_id])

    from schemas import LABEL_NAMES
    sorted_idx = np.argsort(probs)[::-1]
    all_top3 = [
        {"class": LABEL_NAMES[int(i)], "class_id": int(i), "probability": float(probs[i])}
        for i in sorted_idx[:3]
    ]
    return {
        "predicted_class": LABEL_NAMES[class_id],
        "class_id":        class_id,
        "confidence":      confidence,
        "top3_alternatives": all_top3,
    }


def predict_batch(features: np.ndarray) -> list:
    """Run batch prediction. features shape: (N, n_features) float32."""
    raw       = _session.run(None, {_in_name: features})
    probs_all = raw[1]          # shape (N, 5)
    from schemas import LABEL_NAMES
    results = []
    for probs in probs_all:
        class_id   = int(np.argmax(probs))
        confidence = float(probs[class_id])
        sorted_idx = np.argsort(probs)[::-1]
        top3 = [
            {"class": LABEL_NAMES[int(i)], "class_id": int(i), "probability": float(probs[i])}
            for i in sorted_idx[:3]
        ]
        results.append({
            "predicted_class": LABEL_NAMES[class_id],
            "class_id":        class_id,
            "confidence":      confidence,
            "top3_alternatives": top3,
        })
    return results


def get_model_version() -> str:
    if _meta is None:
        return "not_loaded"
    return _meta.get("training_date", "unknown")


def get_model_name() -> str:
    if _meta is None:
        return "not_loaded"
    return _meta.get("model_name", "unknown")
