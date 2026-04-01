"""Загрузка обученного sklearn-pipeline и вероятность класса «фишинг»."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import numpy as np

_MODEL = None
_MODEL_PATH = Path(__file__).resolve().parent / "models" / "url_phishing_lr.joblib"


def load_model():
    global _MODEL
    if _MODEL is not None:
        return _MODEL
    if not _MODEL_PATH.exists():
        return None
    try:
        import joblib

        _MODEL = joblib.load(_MODEL_PATH)
    except Exception:
        _MODEL = None
    return _MODEL


def predict_phishing_proba(features: List[float]) -> float:
    """
    Возвращает P(phishing) в [0, 1].
    Если модели нет — 0.5 (нейтрально).
    """
    m: Optional[object] = load_model()
    if m is None:
        return 0.5
    X = np.asarray(features, dtype=np.float64).reshape(1, -1)
    try:
        proba = m.predict_proba(X)[0]
        return float(proba[1])
    except Exception:
        return 0.5
