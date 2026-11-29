"""Focused tests for feature-matrix construction and split integrity."""

import numpy as np
import pandas as pd
import pytest

from ml.src.features.extractor import URLExtractor
from ml.src.features.schema import FEATURE_NAMES
from ml.src.train_baseline import extract_feature_matrix, validate_split_integrity


def _split(url: str, label: int, domain: str) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {"url": url, "label": label, "registered_domain": domain},
            {
                "url": f"https://{domain}/status",
                "label": 1 - label,
                "registered_domain": f"other-{domain}",
            },
        ]
    )


def test_feature_matrix_has_canonical_dimensions_order_and_finite_values():
    urls = [
        "https://example.com/account?id=12",
        "http://verify-login.test/path",
    ]

    features = extract_feature_matrix(urls)
    expected_first_row = [
        getattr(URLExtractor().extract(urls[0]), name) for name in FEATURE_NAMES
    ]

    assert features.shape == (len(urls), len(FEATURE_NAMES))
    assert np.array_equal(features[0], np.asarray(expected_first_row, dtype=np.float64))
    assert np.isfinite(features).all()


def test_split_integrity_accepts_isolated_binary_splits_and_checks_counts():
    train = _split("https://train.example/login", 0, "train.example")
    validation = _split("https://validation.example/login", 0, "validation.example")

    result = validate_split_integrity(
        train,
        validation,
        expected_train_rows=2,
        expected_validation_rows=2,
        expected_train_label_counts={0: 1, 1: 1},
        expected_validation_label_counts={0: 1, 1: 1},
    )

    assert result["registered_domain_overlap"] == 0
    assert result["train_rows"] == 2
    assert result["validation_rows"] == 2


def test_split_integrity_rejects_registered_domain_overlap():
    train = _split("https://shared.example/login", 0, "shared.example")
    validation = _split("https://shared.example/verify", 0, "shared.example")

    with pytest.raises(ValueError, match="registered-domain overlap"):
        validate_split_integrity(train, validation)


def test_split_integrity_rejects_invalid_labels_and_missing_values():
    train = _split("https://train.example/login", 0, "train.example")
    validation = _split("https://validation.example/login", 0, "validation.example")
    validation.loc[0, "label"] = 2

    with pytest.raises(ValueError, match="labels must be binary"):
        validate_split_integrity(train, validation)

    validation.loc[0, "label"] = 0
    validation.loc[0, "url"] = None
    with pytest.raises(ValueError, match="missing required values"):
        validate_split_integrity(train, validation)
