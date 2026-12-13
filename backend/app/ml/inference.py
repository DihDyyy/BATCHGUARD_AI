"""Host-side ML Inference Engine with SHA-256 and feature-schema verification.

Loads synced models strictly from `models/registry.json`, verifies file integrity
and schema version compatibility, and executes real inference without fabrication.
"""

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.core.exceptions import ModelNotReadyError
from app.features.extractor import extract_feature_vector
from app.features.schema import FEATURE_SCHEMA_VERSION, get_feature_schema_hash
from app.static_analysis.schemas import StaticAnalysisReport

logger = logging.getLogger(__name__)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class MLInferenceService:
    """Manages verified loading and prediction for synced ML models on Host."""

    def __init__(self) -> None:
        self._cached_model_id: str | None = None
        self._cached_bundle: dict[str, Any] | None = None
        self._cached_entry: dict[str, Any] | None = None

    def get_registry(self) -> dict[str, Any]:
        settings = get_settings()
        reg_path = settings.model_registry_path
        if not reg_path.exists():
            return {
                "schema_version": FEATURE_SCHEMA_VERSION,
                "active_model_id": None,
                "updated_at": None,
                "models": [],
            }
        return json.loads(reg_path.read_text(encoding="utf-8-sig"))

    def set_active_model(self, model_id: str) -> dict[str, Any]:
        settings = get_settings()
        reg = self.get_registry()
        models = reg.get("models", [])
        if not any(m.get("model_id") == model_id for m in models):
            raise ModelNotReadyError(f"Model '{model_id}' not found in registry.")
        reg["active_model_id"] = model_id
        settings.model_registry_path.write_text(
            json.dumps(reg, indent=2), encoding="utf-8"
        )
        # Invalidate cache so next predict loads the newly selected model
        self._cached_model_id = None
        self._cached_bundle = None
        self._cached_entry = None
        return reg

    def _load_active_bundle(self) -> tuple[dict[str, Any], dict[str, Any]]:
        settings = get_settings()
        reg = self.get_registry()
        active_id = reg.get("active_model_id")
        models = reg.get("models", [])
        if not active_id or not models:
            raise ModelNotReadyError(
                "No active ML model is registered. Train and sync models from VMware first."
            )

        if self._cached_model_id == active_id and self._cached_bundle is not None and self._cached_entry is not None:
            return self._cached_bundle, self._cached_entry

        entry = next((m for m in models if m.get("model_id") == active_id), None)
        if entry is None:
            raise ModelNotReadyError(f"Active model '{active_id}' missing from registry entries.")

        model_path = settings.models_dir / entry["relative_path"]
        if not model_path.exists():
            raise ModelNotReadyError(f"Model file not found on disk: {model_path}")

        actual_sha = _sha256_file(model_path)
        expected_sha = str(entry.get("sha256", "")).lower()
        if expected_sha and actual_sha != expected_sha:
            raise ModelNotReadyError(
                f"Model SHA-256 integrity check failed for '{active_id}'."
            )

        try:
            import joblib
        except ImportError as exc:
            raise ModelNotReadyError(
                "ML runtime libraries (joblib/scikit-learn/lightgbm) are not installed in Host venv."
            ) from exc

        bundle = joblib.load(model_path)
        bundle_schema = bundle.get("feature_schema_version")
        if bundle_schema and bundle_schema != FEATURE_SCHEMA_VERSION:
            raise ModelNotReadyError(
                f"Feature schema mismatch: model expects {bundle_schema}, runtime has {FEATURE_SCHEMA_VERSION}."
            )
        bundle_hash = bundle.get("feature_schema_sha256")
        if bundle_hash and bundle_hash != get_feature_schema_hash():
            raise ModelNotReadyError(
                "Feature schema fingerprint mismatch between training and inference."
            )

        self._cached_model_id = active_id
        self._cached_bundle = bundle
        self._cached_entry = entry
        logger.info("Loaded verified ML model '%s' (sha256=%s)", active_id, actual_sha[:12])
        return bundle, entry

    def predict(
        self,
        script_text: str,
        static_report: StaticAnalysisReport | None = None,
    ) -> dict[str, Any]:
        """Run verified ML inference on a Batch script."""
        bundle, entry = self._load_active_bundle()
        model = bundle["model"]
        input_mode = bundle.get("input_mode", "feature_vector")

        t0 = time.perf_counter()
        if input_mode == "raw_text_tfidf":
            prob_mal = float(model.predict_proba([script_text])[0][1])
        else:
            vec = extract_feature_vector(script_text, static_report=static_report)
            prob_mal = float(model.predict_proba([vec])[0][1])
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        if prob_mal >= 0.70:
            predicted_label = "Malicious"
        elif prob_mal >= 0.35:
            predicted_label = "Suspicious"
        else:
            predicted_label = "Benign"

        return {
            "available": True,
            "model_id": entry["model_id"],
            "model_name": entry.get("model_name", entry["model_id"]),
            "model_type": entry.get("model_type", "unknown"),
            "version": entry.get("version", "v1.0.0"),
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "predicted_label": predicted_label,
            "malicious_probability": round(prob_mal, 4),
            "benign_probability": round(1.0 - prob_mal, 4),
            "inference_time_ms": elapsed_ms,
        }


ml_inference_service = MLInferenceService()
