"""
Random Forest Training Pipeline

Trains a supervised RandomForestClassifier on any valid labelled CSV dataset
using stratified train/test splitting, persists the trained model via Joblib,
and exports real test-split evaluation metrics.
"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from backend.feature_extractor import FEATURE_COLUMNS
from ml_engine.evaluate_model import evaluate_predictions, save_evaluation_report
from ml_engine.preprocess import ATTACK_CATEGORIES, preprocess_dataset

logger = logging.getLogger(__name__)


def train_random_forest(
    dataset_path: str | Path,
    model_output_path: str | Path = "ml_engine/models/rf_attack_classifier.joblib",
    metrics_output_path: str | Path = "ml_engine/models/evaluation_metrics.json",
    metadata_output_path: str | Path = "ml_engine/models/model_metadata.json",
    test_size: float = 0.25,
    n_estimators: int = 200,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    Runs preprocessing, stratified train/test split, Random Forest training,
    evaluation, and Joblib serialization.
    """
    X, y = preprocess_dataset(dataset_path)

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=16,
        min_samples_split=2,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    metrics = evaluate_predictions(y_test, y_pred, labels=list(ATTACK_CATEGORIES))
    metrics["train_samples"] = int(len(X_train))
    metrics["test_samples"] = int(len(X_test))
    metrics["dataset_path"] = str(dataset_path)
    metrics["trained_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    metrics["feature_importances"] = {
        col: round(float(imp), 4)
        for col, imp in sorted(
            zip(FEATURE_COLUMNS, clf.feature_importances_),
            key=lambda item: item[1],
            reverse=True,
        )
    }

    model_path = Path(model_output_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model": clf,
        "feature_columns": FEATURE_COLUMNS,
        "classes": list(clf.classes_),
        "trained_at": metrics["trained_at"],
    }
    joblib.dump(bundle, model_path)

    save_evaluation_report(metrics, metrics_output_path)

    meta_path = Path(metadata_output_path)
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_payload = {
        "model_type": "RandomForestClassifier",
        "n_estimators": n_estimators,
        "feature_columns": FEATURE_COLUMNS,
        "classes": list(clf.classes_),
        "dataset_path": str(dataset_path),
        "trained_at": metrics["trained_at"],
        "accuracy": metrics["accuracy"],
        "f1_weighted": metrics["f1_weighted"],
    }
    meta_path.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")

    return metrics


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    parser = argparse.ArgumentParser(description="Train Random Forest attack classifier.")
    parser.add_argument(
        "--dataset",
        type=str,
        default="ml_engine/dataset/synthetic_honeypot_sessions.csv",
        help="Path to labelled training CSV dataset.",
    )
    parser.add_argument(
        "--model-out",
        type=str,
        default="ml_engine/models/rf_attack_classifier.joblib",
        help="Output path for Joblib model bundle.",
    )
    parser.add_argument(
        "--metrics-out",
        type=str,
        default="ml_engine/models/evaluation_metrics.json",
        help="Output path for evaluation metrics JSON.",
    )
    parser.add_argument("--test-size", type=float, default=0.25, help="Test split ratio.")
    parser.add_argument("--n-estimators", type=int, default=200, help="Number of trees.")
    args = parser.parse_args()

    metrics = train_random_forest(
        dataset_path=args.dataset,
        model_output_path=args.model_out,
        metrics_output_path=args.metrics_out,
        test_size=args.test_size,
        n_estimators=args.n_estimators,
    )
    print(f"Training complete. Test samples: {metrics['test_samples']}")
    print(f"Accuracy: {metrics['accuracy']:.4f} | Weighted F1: {metrics['f1_weighted']:.4f}")


if __name__ == "__main__":
    main()
