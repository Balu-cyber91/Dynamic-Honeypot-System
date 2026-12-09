"""
Attack Prediction Module

Loads a Joblib-serialized Random Forest classifier and predicts the attack
category, probability distribution, confidence score, and risk level for
extracted session features, handling unknown or low-confidence inputs safely.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import pandas as pd

from backend.feature_extractor import FEATURE_COLUMNS
from ml_engine.preprocess import ATTACK_CATEGORIES, CATEGORY_RISK_LEVEL, prepare_feature_matrix

logger = logging.getLogger(__name__)


@dataclass
class AttackPrediction:
    """Structured prediction result returned by `AttackPredictor`."""

    predicted_category: str
    raw_top_category: str
    confidence: float
    risk_level: str
    is_low_confidence: bool
    probabilities: Dict[str, float]


class AttackPredictor:
    """Loads a saved Random Forest model bundle and runs safe inference."""

    def __init__(
        self,
        model_path: str | Path = "ml_engine/models/rf_attack_classifier.joblib",
        confidence_threshold: float = 0.40,
    ) -> None:
        self.model_path = Path(model_path)
        self.confidence_threshold = float(confidence_threshold)
        self.model = None
        self.feature_columns: List[str] = list(FEATURE_COLUMNS)
        self.classes: List[str] = list(ATTACK_CATEGORIES)
        self.load()

    def load(self) -> None:
        """Loads the Joblib model bundle from `self.model_path`."""
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Trained ML model not found at '{self.model_path}'. Run ml_engine/train_model.py first."
            )
        bundle = joblib.load(self.model_path)
        if isinstance(bundle, dict) and "model" in bundle:
            self.model = bundle["model"]
            self.feature_columns = list(bundle.get("feature_columns", FEATURE_COLUMNS))
            self.classes = list(bundle.get("classes", getattr(self.model, "classes_", ATTACK_CATEGORIES)))
        else:
            self.model = bundle
            self.classes = list(getattr(self.model, "classes_", ATTACK_CATEGORIES))

    def predict_from_features(self, feature_dict: Dict[str, Any]) -> AttackPrediction:
        """
        Predicts attack category from a single feature dictionary.

        Falls back safely to `"Benign or Unknown Activity"` when no activity is
        present or when prediction confidence falls below `confidence_threshold`.
        """
        if self.model is None:
            raise RuntimeError("ML model is not loaded.")

        raw_df = pd.DataFrame([feature_dict])
        X = prepare_feature_matrix(raw_df, feature_columns=self.feature_columns)

        # Guard empty/all-zero session feature vectors
        if float(X.iloc[0].sum()) == 0.0:
            return AttackPrediction(
                predicted_category="Benign or Unknown Activity",
                raw_top_category="Benign or Unknown Activity",
                confidence=1.0,
                risk_level=CATEGORY_RISK_LEVEL["Benign or Unknown Activity"],
                is_low_confidence=False,
                probabilities={"Benign or Unknown Activity": 1.0},
            )

        probs_arr = self.model.predict_proba(X)[0]
        prob_map = {str(cls): round(float(prob), 4) for cls, prob in zip(self.classes, probs_arr)}

        best_idx = int(probs_arr.argmax())
        raw_top = str(self.classes[best_idx])
        confidence = float(probs_arr[best_idx])

        is_low_conf = confidence < self.confidence_threshold
        final_category = "Benign or Unknown Activity" if is_low_conf else raw_top
        risk_level = CATEGORY_RISK_LEVEL.get(final_category, "Medium")

        return AttackPrediction(
            predicted_category=final_category,
            raw_top_category=raw_top,
            confidence=round(confidence, 4),
            risk_level=risk_level,
            is_low_confidence=is_low_conf,
            probabilities=prob_map,
        )

    def predict_batch(self, df: pd.DataFrame) -> List[AttackPrediction]:
        """Predicts attack categories for all rows in a feature DataFrame."""
        if df.empty:
            return []
        results: List[AttackPrediction] = []
        for _, row in df.iterrows():
            results.append(self.predict_from_features(row.to_dict()))
        return results
