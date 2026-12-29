"""
ML inference & explainability service for Deception Scan.

Loads the persisted Joblib model and metadata produced by `ml.training.train`,
runs predictions using the exact same `extract_url_features` module, and
computes per-prediction feature contributions using SHAP TreeExplainer
(falling back cleanly to standardized deviation * global importance if SHAP
cannot explain a particular estimator).
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from app.core.config import get_settings
from ml.features.url_features import FEATURE_DESCRIPTIONS, FEATURE_NAMES

try:
    import shap

    HAS_SHAP = True
except ImportError:  # pragma: no cover
    shap = None  # type: ignore[assignment]
    HAS_SHAP = False


class MLInferenceService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.model: Any | None = None
        self.metadata: dict[str, Any] = {}
        self.feature_config: dict[str, Any] = {}
        self.evaluation_report: dict[str, Any] = {}
        self._explainer: Any | None = None
        self._load_error: str | None = None
        self.reload()

    def reload(self) -> None:
        settings = get_settings()
        model_dir = settings.model_dir_path
        model_path = model_dir / settings.ACTIVE_MODEL_FILE
        meta_path = model_dir / settings.MODEL_METADATA_FILE
        feat_cfg_path = model_dir / "feature_config.json"
        eval_path = model_dir.parent / "evaluation" / "evaluation_report.json"

        with self._lock:
            self.model = None
            self.metadata = {}
            self.feature_config = {}
            self.evaluation_report = {}
            self._explainer = None
            self._load_error = None

            if not model_path.exists():
                self._load_error = "Model artifact not found."
                return

            try:
                self.model = joblib.load(model_path)
                if meta_path.exists():
                    self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
                if feat_cfg_path.exists():
                    self.feature_config = json.loads(feat_cfg_path.read_text(encoding="utf-8"))
                if eval_path.exists():
                    self.evaluation_report = json.loads(eval_path.read_text(encoding="utf-8"))

                # Initialize SHAP TreeExplainer if compatible
                if HAS_SHAP and shap is not None and not hasattr(self.model, "named_steps"):
                    try:
                        self._explainer = shap.TreeExplainer(self.model)
                    except Exception:
                        self._explainer = None
            except Exception as exc:
                self.model = None
                self._load_error = f"Failed to load model artifact: {type(exc).__name__}"

    @property
    def is_available(self) -> bool:
        return self.model is not None

    @property
    def model_name(self) -> str | None:
        return self.metadata.get("model_name")

    @property
    def model_version(self) -> str:
        return str(self.metadata.get("model_version", "unavailable"))

    def predict_with_explanations(
        self, features: dict[str, float]
    ) -> tuple[float, float, dict[str, float], str]:
        """
        Returns (ml_probability_phishing, model_confidence, contributions_by_feature, explain_method).
        """
        if self.model is None:
            raise RuntimeError(self._load_error or "ML model is not loaded.")

        row = pd.DataFrame([[features[name] for name in FEATURE_NAMES]], columns=FEATURE_NAMES, dtype=np.float32)
        probs = self.model.predict_proba(row)[0]
        p_phishing = float(probs[1])
        # Model confidence = distance of winning class probability from 0.50 (mapped to 0.50..1.00 probability of chosen class)
        confidence = float(max(p_phishing, 1.0 - p_phishing))

        contributions: dict[str, float] = {}
        explain_method = "feature_importance_deviation"

        if self._explainer is not None:
            try:
                shap_vals = self._explainer.shap_values(row)
                if isinstance(shap_vals, list):
                    vals = np.asarray(shap_vals[1][0], dtype=float)
                else:
                    arr = np.asarray(shap_vals, dtype=float)
                    vals = arr[0, :, 1] if arr.ndim == 3 else arr[0]
                for name, val in zip(FEATURE_NAMES, vals):
                    contributions[name] = round(float(val), 5)
                explain_method = "shap_tree_explainer"
            except Exception:
                contributions = {}

        if not contributions:
            means = self.feature_config.get("feature_means", {})
            stds = self.feature_config.get("feature_stds", {})
            top_imp = self.metadata.get("top_features", {})
            for name in FEATURE_NAMES:
                mean = float(means.get(name, 0.0))
                std = float(stds.get(name, 1.0)) or 1.0
                imp = float(top_imp.get(name, 0.01))
                z = (features[name] - mean) / std
                contributions[name] = round(float(z * imp), 5)

        return p_phishing, confidence, contributions, explain_method


def describe_feature(name: str) -> str:
    return FEATURE_DESCRIPTIONS.get(name, name.replace("_", " ").capitalize())
