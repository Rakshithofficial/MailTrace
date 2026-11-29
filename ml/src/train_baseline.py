"""Train and evaluate the first Logistic Regression URL phishing baseline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    fbeta_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.src.features.extractor import URLExtractor
from ml.src.features.schema import FEATURE_NAMES

REPO_ROOT = Path(__file__).resolve().parents[2]
TRAIN_PATH = REPO_ROOT / "ml" / "data" / "splits" / "experiment_a_train.csv"
VALIDATION_PATH = REPO_ROOT / "ml" / "data" / "splits" / "experiment_a_val.csv"
ARTIFACT_PATH = REPO_ROOT / "ml" / "artifacts" / "url_lr_baseline.joblib"
OUTPUT_DIR = REPO_ROOT / "ml" / "data" / "processed" / "phase3_baseline"
METRICS_PATH = OUTPUT_DIR / "validation_metrics.json"
PREDICTIONS_PATH = OUTPUT_DIR / "validation_predictions.csv"

EXPECTED_TRAIN_LABEL_COUNTS = {0: 69046, 1: 13483}
EXPECTED_VALIDATION_LABEL_COUNTS = {0: 14794, 1: 1499}
DECISION_THRESHOLD = 0.5


def validate_split_integrity(
    train: pd.DataFrame,
    validation: pd.DataFrame,
    *,
    expected_train_rows: int | None = None,
    expected_validation_rows: int | None = None,
    expected_train_label_counts: dict[int, int] | None = None,
    expected_validation_label_counts: dict[int, int] | None = None,
) -> dict[str, object]:
    """Validate labels, required data, optional expected counts, and domain isolation."""
    required_columns = {"url", "label", "registered_domain"}
    for split_name, frame in (("train", train), ("validation", validation)):
        missing_columns = required_columns - set(frame.columns)
        if missing_columns:
            raise ValueError(f"{split_name} split is missing columns: {sorted(missing_columns)}")
        if frame.empty:
            raise ValueError(f"{split_name} split has no rows")
        if frame[list(required_columns)].isna().any().any():
            raise ValueError(f"{split_name} split contains missing required values")
        if not frame["url"].map(lambda value: isinstance(value, str) and bool(value.strip())).all():
            raise ValueError(f"{split_name} split contains an empty or non-string URL")
        if not frame["registered_domain"].map(
            lambda value: isinstance(value, str) and bool(value.strip())
        ).all():
            raise ValueError(f"{split_name} split contains an empty registered domain")

    def label_counts(frame: pd.DataFrame, split_name: str) -> dict[int, int]:
        labels = pd.to_numeric(frame["label"], errors="coerce")
        if labels.isna().any() or not labels.isin((0, 1)).all():
            raise ValueError(f"{split_name} split labels must be binary values 0 or 1")
        counts = {0: int((labels == 0).sum()), 1: int((labels == 1).sum())}
        if counts[0] == 0 or counts[1] == 0:
            raise ValueError(f"{split_name} split must contain both labels 0 and 1")
        return counts

    train_counts = label_counts(train, "train")
    validation_counts = label_counts(validation, "validation")
    if expected_train_rows is not None and len(train) != expected_train_rows:
        raise ValueError(f"Expected {expected_train_rows} training rows, found {len(train)}")
    if expected_validation_rows is not None and len(validation) != expected_validation_rows:
        raise ValueError(
            f"Expected {expected_validation_rows} validation rows, found {len(validation)}"
        )
    if expected_train_label_counts is not None and train_counts != expected_train_label_counts:
        raise ValueError(
            f"Unexpected training label counts: expected {expected_train_label_counts}, "
            f"found {train_counts}"
        )
    if (
        expected_validation_label_counts is not None
        and validation_counts != expected_validation_label_counts
    ):
        raise ValueError(
            f"Unexpected validation label counts: expected {expected_validation_label_counts}, "
            f"found {validation_counts}"
        )

    train_domains = {value.strip().lower() for value in train["registered_domain"]}
    validation_domains = {value.strip().lower() for value in validation["registered_domain"]}
    overlap = train_domains & validation_domains
    if overlap:
        examples = sorted(overlap)[:5]
        raise ValueError(
            f"Train/validation registered-domain overlap: {len(overlap)} domains, "
            f"examples={examples}"
        )

    return {
        "train_rows": len(train),
        "validation_rows": len(validation),
        "train_label_counts": train_counts,
        "validation_label_counts": validation_counts,
        "train_registered_domains": len(train_domains),
        "validation_registered_domains": len(validation_domains),
        "registered_domain_overlap": 0,
    }


def extract_feature_matrix(
    urls: Sequence[str],
    extractor: URLExtractor | None = None,
) -> np.ndarray:
    """Extract the canonical 32-feature numeric matrix directly from raw URLs."""
    url_extractor = extractor or URLExtractor()
    matrix = np.asarray(
        [
            [getattr(url_extractor.extract(url), name) for name in FEATURE_NAMES]
            for url in urls
        ],
        dtype=np.float64,
    )
    if matrix.shape != (len(urls), len(FEATURE_NAMES)):
        raise ValueError(
            f"Expected feature matrix shape ({len(urls)}, {len(FEATURE_NAMES)}), "
            f"got {matrix.shape}"
        )
    if not np.isfinite(matrix).all():
        raise ValueError("Extracted feature matrix contains non-finite values")
    return matrix


def top_standardized_coefficients(pipeline: Pipeline, count: int = 10) -> list[dict[str, object]]:
    """Return features with the largest absolute standardized Logistic Regression weights."""
    classifier = pipeline.named_steps["logistic_regression"]
    coefficients = classifier.coef_[0]
    ranked_indices = sorted(
        range(len(FEATURE_NAMES)),
        key=lambda index: abs(float(coefficients[index])),
        reverse=True,
    )[:count]
    return [
        {
            "feature": FEATURE_NAMES[index],
            "coefficient": float(coefficients[index]),
            "absolute_coefficient": abs(float(coefficients[index])),
        }
        for index in ranked_indices
    ]


def _read_split(path: Path) -> pd.DataFrame:
    return pd.read_csv(path, usecols=["url", "label", "registered_domain"])


def run_baseline(
    train_path: Path = TRAIN_PATH,
    validation_path: Path = VALIDATION_PATH,
    artifact_path: Path = ARTIFACT_PATH,
    metrics_path: Path = METRICS_PATH,
    predictions_path: Path = PREDICTIONS_PATH,
) -> dict[str, object]:
    """Fit on Experiment A train and evaluate once on its validation split."""
    train = _read_split(train_path)
    validation = _read_split(validation_path)
    integrity = validate_split_integrity(
        train,
        validation,
        expected_train_rows=sum(EXPECTED_TRAIN_LABEL_COUNTS.values()),
        expected_validation_rows=sum(EXPECTED_VALIDATION_LABEL_COUNTS.values()),
        expected_train_label_counts=EXPECTED_TRAIN_LABEL_COUNTS,
        expected_validation_label_counts=EXPECTED_VALIDATION_LABEL_COUNTS,
    )

    extractor = URLExtractor()
    train_features = extract_feature_matrix(train["url"].tolist(), extractor)
    validation_features = extract_feature_matrix(validation["url"].tolist(), extractor)
    train_labels = train["label"].to_numpy(dtype=np.int64)
    validation_labels = validation["label"].to_numpy(dtype=np.int64)

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "logistic_regression",
                LogisticRegression(
                    C=1.0,
                    solver="lbfgs",
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=42,
                ),
            ),
        ]
    )
    pipeline.fit(train_features, train_labels)

    positive_class_index = list(pipeline.classes_).index(1)
    validation_scores = pipeline.predict_proba(validation_features)[:, positive_class_index]
    validation_predictions = (validation_scores >= DECISION_THRESHOLD).astype(np.int64)
    metrics: dict[str, object] = {
        "score_interpretation": (
            "Uncalibrated Logistic Regression scores; not calibrated phishing probabilities."
        ),
        "decision_threshold": DECISION_THRESHOLD,
        "precision": float(precision_score(validation_labels, validation_predictions, zero_division=0)),
        "recall": float(recall_score(validation_labels, validation_predictions, zero_division=0)),
        "f1": float(fbeta_score(validation_labels, validation_predictions, beta=1.0, zero_division=0)),
        "f0_5": float(fbeta_score(validation_labels, validation_predictions, beta=0.5, zero_division=0)),
        "pr_auc_average_precision": float(
            average_precision_score(validation_labels, validation_scores)
        ),
        "roc_auc": float(roc_auc_score(validation_labels, validation_scores)),
        "accuracy": float(accuracy_score(validation_labels, validation_predictions)),
        "confusion_matrix": {
            "labels": [0, 1],
            "rows_actual_columns_predicted": confusion_matrix(
                validation_labels, validation_predictions, labels=[0, 1]
            ).tolist(),
        },
        "validation_rows": len(validation),
        "train_rows": len(train),
        "train_label_counts": integrity["train_label_counts"],
        "validation_label_counts": integrity["validation_label_counts"],
        "split_integrity": integrity,
        "feature_names": list(FEATURE_NAMES),
        "model": {
            "pipeline": ["StandardScaler", "LogisticRegression"],
            "C": 1.0,
            "solver": "lbfgs",
            "max_iter": 1000,
            "class_weight": "balanced",
            "random_state": 42,
        },
        "top_10_absolute_standardized_coefficients": top_standardized_coefficients(pipeline),
    }

    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    predictions_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, artifact_path)
    metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    pd.DataFrame(
        {
            "url": validation["url"],
            "true_label": validation_labels,
            "uncalibrated_score": validation_scores,
            "predicted_label": validation_predictions,
            "threshold": DECISION_THRESHOLD,
        }
    ).to_csv(predictions_path, index=False)
    return metrics


def main() -> None:
    metrics = run_baseline()
    print(json.dumps(metrics, indent=2))
    print(f"Model artifact: {ARTIFACT_PATH}")
    print(f"Validation metrics: {METRICS_PATH}")
    print(f"Validation predictions: {PREDICTIONS_PATH}")


if __name__ == "__main__":
    main()
