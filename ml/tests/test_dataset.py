"""Tests for dataset validation, source provenance, leakage audit, and domain-grouped splits."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from ml.src.dataset import (
    DEFAULT_PROCESSED_DIR,
    DEFAULT_RAW_CSV_PATH,
    EXCLUDED_COLUMNS,
    EXCLUDED_DATASET_METADATA,
    EXCLUDED_PHISHTANK_METADATA,
    EXCLUDED_PRECOMPUTED_FEATURES,
    load_experiment_a,
    load_experiment_b,
    validate_dataset,
)
from ml.src.features.extractor import extract_url_features
from ml.src.features.schema import FEATURE_NAMES
from ml.src.split import (
    DEFAULT_SPLITS_DIR,
    FORCED_TEST_DOMAINS,
    extract_registered_domain,
    generate_splits,
)


@pytest.fixture(scope="module")
def validation_result():
    """Run validation once for tests."""
    return validate_dataset()


@pytest.fixture(scope="module")
def split_summary():
    """Load split summary report."""
    summary_path = DEFAULT_PROCESSED_DIR / "split_summary_report.json"
    if not summary_path.exists():
        generate_splits()
    with open(summary_path, "r", encoding="utf-8") as f:
        return json.load(f)


def test_actual_row_counts_match_reference(validation_result):
    """Verify raw dataset has exactly 154,872 rows, 98,641 legitimate, 56,231 phishing."""
    assert validation_result.total_rows == 154872
    assert validation_result.label_distribution[0] == 98641
    assert validation_result.label_distribution[1] == 56231
    assert validation_result.total_columns == 36
    assert validation_result.status == "PASSED"


def test_source_partition_accounting(validation_result):
    """Verify source partition membership matches known reference numbers."""
    sources = validation_result.source_distribution
    assert sources["Dataset.csv"]["total"] == 110205
    assert sources["Dataset.csv"]["label_0"] == 98641
    assert sources["Dataset.csv"]["label_1"] == 11564

    assert sources["verified_online.csv (PhishTank)"]["total"] == 39641
    assert sources["verified_online.csv (PhishTank)"]["label_0"] == 0
    assert sources["verified_online.csv (PhishTank)"]["label_1"] == 39641

    assert sources["Both datasets"]["total"] == 5026
    assert sources["Both datasets"]["label_0"] == 0
    assert sources["Both datasets"]["label_1"] == 5026


def test_zero_raw_duplicate_urls(validation_result):
    """Verify exactly 0 duplicate raw URLs exist."""
    assert validation_result.duplicate_raw_urls == 0
    assert validation_result.empty_or_null_urls == 0


def test_zero_conflicting_label_urls(validation_result):
    """Verify exactly 0 URLs map to conflicting labels."""
    assert validation_result.conflicting_label_urls == 0


def test_precomputed_columns_excluded_from_features():
    """Verify precomputed CSV feature columns are not used as ML features.

    23 of 24 precomputed CSV column names do not exist in FEATURE_NAMES.
    'is_https' is recomputed dynamically by Phase 1 extractor from the normalized scheme.
    Neither is_https nor any other precomputed column is loaded into dataset records.
    """
    assert len(EXCLUDED_PRECOMPUTED_FEATURES) == 24
    for col in EXCLUDED_PRECOMPUTED_FEATURES:
        if col != "is_https":
            assert col not in FEATURE_NAMES, f"Precomputed column '{col}' leaked into FEATURE_NAMES"

    # Confirm loaded records only contain url, label, source
    sample_records = load_experiment_a()[:5]
    for rec in sample_records:
        assert set(rec.keys()) == {"url", "label", "source"}
        for col in EXCLUDED_PRECOMPUTED_FEATURES:
            assert col not in rec


def test_source_metadata_excluded_from_features():
    """Verify assembly metadata (source, label_name, etc.) is excluded from feature vector."""
    for col in EXCLUDED_DATASET_METADATA:
        assert col not in FEATURE_NAMES, f"Metadata column '{col}' leaked into FEATURE_NAMES"


def test_phishtank_metadata_excluded_from_features():
    """Verify PhishTank-exclusive metadata (phish_id, etc.) is excluded from feature vector."""
    assert len(EXCLUDED_PHISHTANK_METADATA) == 7
    for col in EXCLUDED_PHISHTANK_METADATA:
        assert col not in FEATURE_NAMES, f"PhishTank metadata '{col}' leaked into FEATURE_NAMES"


def test_total_excluded_columns_count():
    """Verify exactly 34 columns are documented and excluded."""
    assert len(EXCLUDED_COLUMNS) == 34


def test_all_32_features_recomputed_from_raw_url():
    """Verify Phase 1 extractor computes exactly 32 features from raw URL alone."""
    test_url = "https://secure-login.example.com/auth/login.php?user=test#token=abc"
    feat = extract_url_features(test_url)
    feat_dict = feat.to_dict()
    assert len(feat_dict) == 32
    assert set(feat_dict.keys()) == set(FEATURE_NAMES)
    feat.validate()


def test_registered_domain_grouping_via_psl():
    """Verify domain extraction isolates registered domain via offline PSL."""
    dom1 = extract_registered_domain("https://sub.login.example.com/path")
    assert dom1 == "example.com"

    dom2 = extract_registered_domain("https://phish.sub.co.uk/secure")
    assert dom2 == "sub.co.uk" or dom2 == "phish.sub.co.uk"  # depending on PSL co.uk rule

    dom3 = extract_registered_domain("http://192.168.1.1/admin")
    assert dom3 == "192.168.1.1"


def test_experiment_a_cohort_row_count():
    """Verify Experiment A cohort has exactly 115,231 rows."""
    exp_a = load_experiment_a()
    assert len(exp_a) == 115231
    legit = sum(1 for r in exp_a if r["label"] == 0)
    phish = sum(1 for r in exp_a if r["label"] == 1)
    assert legit == 98641
    assert phish == 16590


def test_experiment_b_cohort_row_count():
    """Verify Experiment B cohort contains all 154,872 rows."""
    exp_b = load_experiment_b()
    assert len(exp_b) == 154872


def test_mixed_label_domains_allocated_to_test(split_summary):
    """Verify all 635 rows from genuine mixed-label domains are allocated exclusively to test."""
    assert split_summary["mixed_label_test_rows_count"] == 635

    # Verify directly from split files
    b_test_file = DEFAULT_SPLITS_DIR / "experiment_b_test.csv"
    b_train_file = DEFAULT_SPLITS_DIR / "experiment_b_train.csv"
    b_val_file = DEFAULT_SPLITS_DIR / "experiment_b_val.csv"

    test_mixed = 0
    with open(b_test_file, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["registered_domain"] in FORCED_TEST_DOMAINS:
                test_mixed += 1
    assert test_mixed == 635

    # Confirm 0 rows in train or val
    with open(b_train_file, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            assert row["registered_domain"] not in FORCED_TEST_DOMAINS

    with open(b_val_file, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            assert row["registered_domain"] not in FORCED_TEST_DOMAINS


def test_no_domain_overlap_between_splits_experiment_a():
    """Verify zero domain overlap between train, val, and test in Experiment A."""
    a_train_file = DEFAULT_SPLITS_DIR / "experiment_a_train.csv"
    a_val_file = DEFAULT_SPLITS_DIR / "experiment_a_val.csv"
    a_test_file = DEFAULT_SPLITS_DIR / "experiment_a_test.csv"

    def get_domains(p: Path) -> set[str]:
        with open(p, "r", encoding="utf-8") as f:
            return {r["registered_domain"] for r in csv.DictReader(f)}

    train_doms = get_domains(a_train_file)
    val_doms = get_domains(a_val_file)
    test_doms = get_domains(a_test_file)

    assert len(train_doms & val_doms) == 0
    assert len(train_doms & test_doms) == 0
    assert len(val_doms & test_doms) == 0


def test_no_domain_overlap_between_splits_experiment_b():
    """Verify zero domain overlap between all 4 partitions in Experiment B."""
    b_train_file = DEFAULT_SPLITS_DIR / "experiment_b_train.csv"
    b_val_file = DEFAULT_SPLITS_DIR / "experiment_b_val.csv"
    b_test_file = DEFAULT_SPLITS_DIR / "experiment_b_test.csv"
    b_pt_eval_file = DEFAULT_SPLITS_DIR / "experiment_b_pt_eval.csv"

    def get_domains(p: Path) -> set[str]:
        with open(p, "r", encoding="utf-8") as f:
            return {r["registered_domain"] for r in csv.DictReader(f)}

    train_doms = get_domains(b_train_file)
    val_doms = get_domains(b_val_file)
    test_doms = get_domains(b_test_file)
    pt_eval_doms = get_domains(b_pt_eval_file)

    assert len(train_doms & val_doms) == 0
    assert len(train_doms & test_doms) == 0
    assert len(train_doms & pt_eval_doms) == 0
    assert len(val_doms & test_doms) == 0
    assert len(val_doms & pt_eval_doms) == 0
    assert len(test_doms & pt_eval_doms) == 0


def test_common_holdout_domains_identical_between_experiments():
    """Verify Experiment A and Experiment B test holdouts share identical registered domains."""
    a_test_file = DEFAULT_SPLITS_DIR / "experiment_a_test.csv"
    b_test_file = DEFAULT_SPLITS_DIR / "experiment_b_test.csv"

    with open(a_test_file, "r", encoding="utf-8") as f:
        a_doms = {r["registered_domain"] for r in csv.DictReader(f)}

    with open(b_test_file, "r", encoding="utf-8") as f:
        b_doms = {r["registered_domain"] for r in csv.DictReader(f)}

    assert a_doms == b_doms


def test_phishtank_eval_partition_is_phishing_only():
    """Verify pt_eval partition contains 100% phishing records (label 1)."""
    pt_eval_file = DEFAULT_SPLITS_DIR / "experiment_b_pt_eval.csv"
    with open(pt_eval_file, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            assert row["label"] == "1"


def test_split_files_row_totals():
    """Verify exact total row counts in generated split files."""
    def count_rows(p: Path) -> int:
        with open(p, "r", encoding="utf-8") as f:
            return sum(1 for _ in csv.DictReader(f))

    a_total = (
        count_rows(DEFAULT_SPLITS_DIR / "experiment_a_train.csv")
        + count_rows(DEFAULT_SPLITS_DIR / "experiment_a_val.csv")
        + count_rows(DEFAULT_SPLITS_DIR / "experiment_a_test.csv")
    )
    assert a_total == 115231

    b_total = (
        count_rows(DEFAULT_SPLITS_DIR / "experiment_b_train.csv")
        + count_rows(DEFAULT_SPLITS_DIR / "experiment_b_val.csv")
        + count_rows(DEFAULT_SPLITS_DIR / "experiment_b_test.csv")
        + count_rows(DEFAULT_SPLITS_DIR / "experiment_b_pt_eval.csv")
    )
    assert b_total == 154872
