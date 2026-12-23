"""
Real-time inference engine.
Accepts feature dicts or DataFrames and returns predictions + confidence.
"""
import os, pickle, logging
import pandas as pd
from typing import Union, Dict, List, Tuple

log = logging.getLogger(__name__)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")
ENCODER_PATH = os.path.join(os.path.dirname(__file__), "encoders.pkl")

_clf = None
_encoders = None


def _load():
    global _clf, _encoders
    if _clf is None:
        if not os.path.exists(MODEL_PATH):
            log.warning("Model not found; using dummy classifier.")
            _clf = "dummy"
            _encoders = {}
            return
        with open(MODEL_PATH, "rb") as f:
            _clf = pickle.load(f)
        with open(ENCODER_PATH, "rb") as f:
            _encoders = pickle.load(f)
        log.info("ML model loaded.")


def _prepare_features(flow: Dict) -> pd.DataFrame:
    """Convert a flow dict into a model-ready DataFrame row."""
    from ml_engine.features import CATEGORICAL_COLS
    _load()
    encoders = _encoders
    feature_cols = encoders.get("feature_cols", [])

    row = {col: flow.get(col, 0) for col in feature_cols + CATEGORICAL_COLS}
    df = pd.DataFrame([row])

    for col in CATEGORICAL_COLS:
        if col in df.columns and col in encoders:
            le = encoders[col]
            df[col] = df[col].astype(str).apply(
                lambda x: x if x in le.classes_ else le.classes_[0])
            df[col] = le.transform(df[col])

    scaler = encoders.get("scaler")
    if scaler and feature_cols:
        df_num = df[feature_cols].fillna(0)
        df[feature_cols] = scaler.transform(df_num)

    return df[feature_cols] if feature_cols else df


def predict(flow: Dict) -> Tuple[int, float, str]:
    """
    Predict a single flow.
    Returns (label, confidence, category)
      label: 0=Normal, 1=Attack
    """
    _load()
    if _clf == "dummy":
        # Simple heuristic for demo when no model is trained
        label = _heuristic(flow)
        return label, 0.75 if label else 0.95, "Attack" if label else "Normal"

    X = _prepare_features(flow)
    label = int(_clf.predict(X)[0])
    proba = _clf.predict_proba(X)[0]
    confidence = float(proba[label])
    category = "Attack" if label == 1 else "Normal"
    return label, confidence, category


def predict_batch(flows: List[Dict]) -> List[Tuple[int, float, str]]:
    """Predict a list of flows."""
    return [predict(f) for f in flows]


def _heuristic(flow: Dict) -> int:
    """Rule-based fallback when model is not trained."""
    src = flow.get("src_bytes", 0)
    dst = flow.get("dst_bytes", 0)
    serror = flow.get("serror_rate", 0)
    rerror = flow.get("rerror_rate", 0)
    count = flow.get("count", 0)

    if serror > 0.7 or rerror > 0.7:
        return 1  # likely DoS/Probe
    if count > 200 and src < 10:
        return 1  # scan pattern
    if src > 1_000_000:
        return 1  # large outbound
    return 0


def retrain_incremental(new_samples: List[Dict], new_labels: List[int]):
    """
    Placeholder for incremental retraining.
    In practice: append samples to dataset and retrigger full retrain.
    """
    log.info(f"Queued {len(new_samples)} new samples for retraining.")
    # Persist to feedback file for offline batch retraining
    import json, time
    feedback_path = os.path.join(os.path.dirname(__file__), "feedback_queue.jsonl")
    with open(feedback_path, "a") as f:
        for sample, label in zip(new_samples, new_labels):
            f.write(json.dumps({"features": sample, "label": label,
                                "ts": time.time()}) + "\n")
