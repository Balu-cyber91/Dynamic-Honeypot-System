"""Unit tests for Phase 4: ML Preprocessing, Training, Evaluation, and Prediction."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.feature_extractor import FeatureExtractor
from ml_engine.evaluate_model import evaluate_predictions, load_evaluation_report
from ml_engine.generate_synthetic_dataset import generate_dataset
from ml_engine.predict_attack import AttackPredictor
from ml_engine.preprocess import ATTACK_CATEGORIES, preprocess_dataset
from ml_engine.train_model import train_random_forest


def test_ml_pipeline_end_to_end(tmp_path: Path) -> None:
    dataset_path = generate_dataset(tmp_path / "synth.csv", samples_per_class=30, seed=7)
    X, y = preprocess_dataset(dataset_path)
    assert len(X) == 300
    assert set(y.unique()) == set(ATTACK_CATEGORIES)

    model_path = tmp_path / "rf.joblib"
    metrics_path = tmp_path / "metrics.json"
    meta_path = tmp_path / "meta.json"

    metrics = train_random_forest(
        dataset_path=dataset_path,
        model_output_path=model_path,
        metrics_output_path=metrics_path,
        metadata_output_path=meta_path,
        n_estimators=50,
    )
    assert model_path.exists()
    assert metrics_path.exists()
    assert 0.0 <= metrics["accuracy"] <= 1.0
    assert len(metrics["confusion_matrix"]) == 10

    loaded_metrics = load_evaluation_report(metrics_path)
    assert loaded_metrics is not None
    assert loaded_metrics["sample_count"] == metrics["test_samples"]

    predictor = AttackPredictor(model_path=model_path, confidence_threshold=0.40)
    extractor = FeatureExtractor("qcowrie/data/malicious_domains.txt")

    # Resource hijacking prediction
    miner_features = extractor.extract_from_commands(
        ["./xmrig -o pool.minexmr.com:443 -u wallet"],
        duration_seconds=20.0,
        success_logins=1,
    )
    pred_miner = predictor.predict_from_features(miner_features)
    assert pred_miner.predicted_category == "Resource Hijacking"
    assert pred_miner.risk_level == "Critical"
    assert pred_miner.confidence >= 0.40

    # Brute force prediction
    bf_features = extractor.extract_from_commands(
        [],
        duration_seconds=12.0,
        failed_logins=25,
        success_logins=0,
        unique_usernames=6,
    )
    pred_bf = predictor.predict_from_features(bf_features)
    assert pred_bf.predicted_category == "Brute Force"

    # Empty features fallback
    empty_pred = predictor.predict_from_features({})
    assert empty_pred.predicted_category == "Benign or Unknown Activity"

    # Low-confidence threshold fallback
    strict_predictor = AttackPredictor(model_path=model_path, confidence_threshold=0.9999)
    low_conf_pred = strict_predictor.predict_from_features(miner_features)
    if low_conf_pred.confidence < 0.9999:
        assert low_conf_pred.is_low_confidence is True
        assert low_conf_pred.predicted_category == "Benign or Unknown Activity"


def test_evaluate_predictions_metrics() -> None:
    y_true = ["Reconnaissance", "Tool Transfer", "Brute Force", "Persistence"]
    y_pred = ["Reconnaissance", "Tool Transfer", "Initial Access", "Persistence"]
    result = evaluate_predictions(y_true, y_pred)
    assert result["accuracy"] == 0.75
    assert result["sample_count"] == 4
    assert len(result["confusion_matrix"]) == len(ATTACK_CATEGORIES)
