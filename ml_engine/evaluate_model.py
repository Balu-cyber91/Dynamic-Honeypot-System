"""
Model Evaluation Module

Computes classification metrics (accuracy, precision, recall, F1-score,
per-class metrics, and confusion matrix) from true and predicted labels,
and persists structured evaluation artifacts for the dashboard and reports.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from ml_engine.preprocess import ATTACK_CATEGORIES


def evaluate_predictions(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    labels: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Calculates actual evaluation metrics and confusion matrix."""
    label_list = labels or list(ATTACK_CATEGORIES)

    acc = float(accuracy_score(y_true, y_pred))
    prec_weighted = float(precision_score(y_true, y_pred, labels=label_list, average="weighted", zero_division=0))
    rec_weighted = float(recall_score(y_true, y_pred, labels=label_list, average="weighted", zero_division=0))
    f1_weighted = float(f1_score(y_true, y_pred, labels=label_list, average="weighted", zero_division=0))

    prec_macro = float(precision_score(y_true, y_pred, labels=label_list, average="macro", zero_division=0))
    rec_macro = float(recall_score(y_true, y_pred, labels=label_list, average="macro", zero_division=0))
    f1_macro = float(f1_score(y_true, y_pred, labels=label_list, average="macro", zero_division=0))

    cm = confusion_matrix(y_true, y_pred, labels=label_list)
    report_dict = classification_report(
        y_true,
        y_pred,
        labels=label_list,
        output_dict=True,
        zero_division=0,
    )

    return {
        "labels": label_list,
        "sample_count": int(len(y_true)),
        "accuracy": round(acc, 4),
        "precision_weighted": round(prec_weighted, 4),
        "recall_weighted": round(rec_weighted, 4),
        "f1_weighted": round(f1_weighted, 4),
        "precision_macro": round(prec_macro, 4),
        "recall_macro": round(rec_macro, 4),
        "f1_macro": round(f1_macro, 4),
        "confusion_matrix": np.asarray(cm, dtype=int).tolist(),
        "classification_report": report_dict,
    }


def save_evaluation_report(metrics: Dict[str, Any], output_path: str | Path) -> Path:
    """Writes evaluation metrics JSON to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return path


def load_evaluation_report(metrics_path: str | Path) -> Optional[Dict[str, Any]]:
    """Loads persisted evaluation metrics JSON if available."""
    path = Path(metrics_path)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
