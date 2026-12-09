"""
Preprocessing Module for Supervised Attack Classification

Defines the 10 canonical attack categories, risk severity mappings, CSV dataset
loading/validation, and feature matrix preparation using `FEATURE_COLUMNS`.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from backend.feature_extractor import FEATURE_COLUMNS

logger = logging.getLogger(__name__)

ATTACK_CATEGORIES: List[str] = [
    "Reconnaissance",
    "Brute Force",
    "Initial Access",
    "Privilege Escalation",
    "Tool Transfer",
    "Malware Deployment",
    "Persistence",
    "Resource Hijacking",
    "Data Exfiltration",
    "Benign or Unknown Activity",
]

CATEGORY_RISK_LEVEL: Dict[str, str] = {
    "Reconnaissance": "Low",
    "Brute Force": "Medium",
    "Initial Access": "Medium",
    "Privilege Escalation": "High",
    "Tool Transfer": "High",
    "Malware Deployment": "Critical",
    "Persistence": "High",
    "Resource Hijacking": "Critical",
    "Data Exfiltration": "Critical",
    "Benign or Unknown Activity": "Low",
}


def load_labelled_dataset(csv_path: str | Path, label_col: str = "label") -> pd.DataFrame:
    """Loads and validates a labelled CSV dataset."""
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset CSV not found: {path}")

    df = pd.read_csv(path)
    if df.empty:
        raise ValueError(f"Dataset CSV is empty: {path}")
    if label_col not in df.columns:
        raise ValueError(f"Dataset CSV missing required label column '{label_col}'.")

    # Normalize label strings and filter unknown NaN labels
    df = df.copy()
    df[label_col] = df[label_col].astype(str).str.strip()
    df = df[df[label_col].isin(ATTACK_CATEGORIES)].reset_index(drop=True)
    if df.empty:
        raise ValueError("No rows match the canonical 10 attack categories.")
    return df


def prepare_feature_matrix(
    df: pd.DataFrame,
    feature_columns: Optional[List[str]] = None,
) -> pd.DataFrame:
    """
    Ensures all canonical feature columns exist, coerces non-numeric values to 0.0,
    and replaces NaN/inf safely.
    """
    cols = feature_columns or FEATURE_COLUMNS
    aligned = pd.DataFrame(index=df.index)
    for col in cols:
        if col in df.columns:
            series = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
        else:
            series = pd.Series(0.0, index=df.index, dtype=np.float64)
        aligned[col] = series.replace([np.inf, -np.inf], 0.0).astype(np.float64)
    return aligned


def preprocess_dataset(
    csv_path: str | Path,
    label_col: str = "label",
    feature_columns: Optional[List[str]] = None,
) -> Tuple[pd.DataFrame, pd.Series]:
    """Loads a CSV dataset and returns `(X, y)` ready for scikit-learn."""
    df = load_labelled_dataset(csv_path, label_col=label_col)
    X = prepare_feature_matrix(df, feature_columns=feature_columns)
    y = df[label_col].astype(str)
    return X, y
