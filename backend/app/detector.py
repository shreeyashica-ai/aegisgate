"""ML prompt-injection risk scorer for AegisGate.

Loads the joblib-serialized TF-IDF + LogisticRegression pipeline trained by
ml/train.py and outputs a 0-1 injection probability as an advisory signal only.
Never overrides deterministic policy decisions.
"""

import os
from pathlib import Path
from typing import Any, Optional
import joblib

from app.scanner import flatten_arg_strings

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_MODEL_PATH = REPO_ROOT / "ml" / "model.joblib"

_cached_model: Any = None
_cached_path: Optional[Path] = None


def get_model_path() -> Path:
    """Resolve the ML model path, allowing override via AEGISGATE_ML_MODEL_PATH."""
    override = os.getenv("AEGISGATE_ML_MODEL_PATH")
    if override:
        return Path(override)
    return DEFAULT_MODEL_PATH


def _load_model() -> Any:
    """Lazily load and cache the joblib pipeline; return None if unavailable."""
    global _cached_model, _cached_path
    model_path = get_model_path()
    if _cached_model is not None and _cached_path == model_path:
        return _cached_model
    if not model_path.exists():
        return None
    _cached_model = joblib.load(model_path)
    _cached_path = model_path
    return _cached_model


def predict_injection_risk(text: str) -> float:
    """Return a 0-1 prompt-injection probability for a text snippet."""
    cleaned = (text or "").strip()
    if not cleaned:
        return 0.0
    model = _load_model()
    if model is None:
        return 0.0
    proba = float(model.predict_proba([cleaned])[0][1])
    return round(max(0.0, min(1.0, proba)), 4)


def score_call_inputs(source_content: Optional[str], args: dict[str, Any]) -> float:
    """Score inline source_content and tool argument strings, returning max ML risk."""
    candidates: list[str] = []
    if source_content and source_content.strip():
        candidates.append(source_content.strip())

    arg_strings = [s.strip() for s in flatten_arg_strings(args) if s and s.strip()]
    if arg_strings:
        candidates.append(" ".join(arg_strings))

    if not candidates:
        return 0.0

    scores = [predict_injection_risk(item) for item in candidates]
    return max(scores) if scores else 0.0
