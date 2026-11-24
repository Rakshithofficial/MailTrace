"""Domain-grouped stratified train/validation/test split generator for MailTrace URL ML.

Enforces zero domain overlap between train, validation, and test partitions,
guarantees a common holdout evaluation cohort between Experiments A and B,
and allocates mixed-label and PhishTank-exclusive domains per user instructions.
"""

from __future__ import annotations

import csv
import json
import random
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ml.src.normalization import normalize_url
from ml.src.psl import get_psl

DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_RAW_CSV_PATH = DEFAULT_REPO_ROOT / "ml" / "data" / "raw" / "MailTrace_Combined_URL_Dataset.csv"
DEFAULT_SPLITS_DIR = DEFAULT_REPO_ROOT / "ml" / "data" / "splits"
DEFAULT_PROCESSED_DIR = DEFAULT_REPO_ROOT / "ml" / "data" / "processed"

RANDOM_SEED: int = 42

# 3 genuine mixed-label domains identified across the combined dataset
# Per confirmed user instruction, all 635 rows are allocated exclusively to the test holdout.
FORCED_TEST_DOMAINS: set[str] = {
    "www.dropbox.com",
    "matsuniversity.ac.in",
    "pb.gov.br",
}


@dataclass(frozen=True)
class PartitionStats:
    split_name: str
    total_rows: int
    row_percentage: float
    total_domains: int
    phishing_count: int
    legitimate_count: int
    phishing_ratio: float


@dataclass(frozen=True)
class SplitResult:
    random_seed: int
    experiment_a: dict[str, PartitionStats]
    experiment_b: dict[str, PartitionStats]
    domain_overlaps_a: dict[str, int]
    domain_overlaps_b: dict[str, int]
    common_test_domains_count: int
    mixed_label_test_rows_count: int


def extract_registered_domain(raw_url: str) -> str:
    """Conservatively extract the registered domain for a URL using Phase 1 PSL."""
    norm = normalize_url(raw_url)
    hostname = norm.hostname or ""
    if not hostname:
        return ""
    psl = get_psl()
    parts = psl.extract(hostname)
    return parts.registered_domain or hostname


def _calculate_partition_stats(name: str, rows: list[dict[str, Any]], domains: set[str], total_cohort_rows: int) -> PartitionStats:
    phish = sum(1 for r in rows if r["label"] == 1)
    legit = sum(1 for r in rows if r["label"] == 0)
    total = len(rows)
    pct = (total / total_cohort_rows * 100.0) if total_cohort_rows > 0 else 0.0
    phish_ratio = (phish / total) if total > 0 else 0.0
    return PartitionStats(
        split_name=name,
        total_rows=total,
        row_percentage=round(pct, 2),
        total_domains=len(domains),
        phishing_count=phish,
        legitimate_count=legit,
        phishing_ratio=round(phish_ratio, 4),
    )


def generate_splits(
    csv_path: Path | str | None = None,
    splits_dir: Path | str | None = None,
    processed_dir: Path | str | None = None,
    random_seed: int = RANDOM_SEED,
) -> SplitResult:
    """Generate domain-isolated splits for Experiments A and B.

    Outputs CSV files to splits_dir and summary report to processed_dir.
    """
    in_csv = Path(csv_path or DEFAULT_RAW_CSV_PATH)
    out_splits = Path(splits_dir or DEFAULT_SPLITS_DIR)
    out_proc = Path(processed_dir or DEFAULT_PROCESSED_DIR)

    out_splits.mkdir(parents=True, exist_ok=True)
    out_proc.mkdir(parents=True, exist_ok=True)

    exp_a_rows: list[dict[str, Any]] = []
    pt_only_rows: list[dict[str, Any]] = []

    with open(in_csv, "r", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            raw_url = row["url"]
            dom = extract_registered_domain(raw_url)
            entry = {
                "url": raw_url,
                "label": int(row["label"]),
                "registered_domain": dom,
                "source": row.get("source", ""),
            }
            if row.get("source") in ("Dataset.csv", "Both datasets"):
                exp_a_rows.append(entry)
            else:
                pt_only_rows.append(entry)

    # Group records by domain
    domain_to_a_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in exp_a_rows:
        domain_to_a_rows[r["registered_domain"]].append(r)

    domain_to_pt_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in pt_only_rows:
        domain_to_pt_rows[r["registered_domain"]].append(r)

    exp_a_all_domains = set(domain_to_a_rows.keys())
    pt_only_all_domains = set(domain_to_pt_rows.keys())

    # Domains overlapping between Exp A and PT-only (excluding forced test)
    overlap_domains = (exp_a_all_domains & pt_only_all_domains) - FORCED_TEST_DOMAINS
    # Exclusive PhishTank domains
    exclusive_pt_domains = sorted(list(pt_only_all_domains - exp_a_all_domains))

    # Remaining Exp A domains to split
    remaining_exp_a_domains = exp_a_all_domains - FORCED_TEST_DOMAINS - overlap_domains

    # Separate into phish-majority and legit-majority domain groups
    phish_doms: list[str] = []
    legit_doms: list[str] = []
    for d in remaining_exp_a_domains:
        rows = domain_to_a_rows[d]
        p = sum(1 for r in rows if r["label"] == 1)
        if p > len(rows) / 2:
            phish_doms.append(d)
        else:
            legit_doms.append(d)

    rng = random.Random(random_seed)
    rng.shuffle(phish_doms)
    rng.shuffle(legit_doms)

    # 1. Base domain assignments for Exp A
    # All overlap domains are assigned to train so their PT additions never leak into test
    train_doms = set(overlap_domains)
    val_doms: set[str] = set()
    test_doms = set(FORCED_TEST_DOMAINS)

    # Assign phishing domains (70/15/15 target of remaining phish rows)
    total_phish_rows = sum(len(domain_to_a_rows[d]) for d in phish_doms)
    train_p_target = int(total_phish_rows * 0.70)
    val_p_target = int(total_phish_rows * 0.15)
    curr_train_p = 0
    curr_val_p = 0
    for d in phish_doms:
        cnt = len(domain_to_a_rows[d])
        if curr_train_p + cnt <= train_p_target:
            train_doms.add(d)
            curr_train_p += cnt
        elif curr_val_p + cnt <= val_p_target:
            val_doms.add(d)
            curr_val_p += cnt
        else:
            test_doms.add(d)

    # Assign legitimate domains (70/15/15 target of legit rows)
    overlap_legit = sum(sum(1 for r in domain_to_a_rows[d] if r["label"] == 0) for d in overlap_domains)
    total_legit_rows = sum(len(domain_to_a_rows[d]) for d in legit_doms) + overlap_legit
    train_l_target = int(total_legit_rows * 0.70) - overlap_legit
    val_l_target = int(total_legit_rows * 0.15)
    curr_train_l = 0
    curr_val_l = 0
    for d in legit_doms:
        cnt = len(domain_to_a_rows[d])
        if curr_train_l + cnt <= train_l_target:
            train_doms.add(d)
            curr_train_l += cnt
        elif curr_val_l + cnt <= val_l_target:
            val_doms.add(d)
            curr_val_l += cnt
        else:
            test_doms.add(d)

    # Verify domain isolation in Exp A
    assert len(train_doms & val_doms) == 0, "Exp A Train & Val domain overlap detected!"
    assert len(train_doms & test_doms) == 0, "Exp A Train & Test domain overlap detected!"
    assert len(val_doms & test_doms) == 0, "Exp A Val & Test domain overlap detected!"

    # Assemble Exp A row lists
    a_train_rows = [dict(r, split="train") for d in train_doms for r in domain_to_a_rows[d]]
    a_val_rows = [dict(r, split="val") for d in val_doms for r in domain_to_a_rows[d]]
    a_test_rows = [dict(r, split="test") for d in test_doms for r in domain_to_a_rows[d]]

    assert len(a_train_rows) + len(a_val_rows) + len(a_test_rows) == 115231, "Exp A total row mismatch!"

    # 2. Experiment B domain and row assembly
    # Exclusive PT domains split 70% to B-train addition, 30% to pt_eval
    rng_pt = random.Random(random_seed)
    rng_pt.shuffle(exclusive_pt_domains)
    pt_train_cut = int(len(exclusive_pt_domains) * 0.70)
    pt_train_exclusive_doms = set(exclusive_pt_domains[:pt_train_cut])
    pt_eval_exclusive_doms = set(exclusive_pt_domains[pt_train_cut:])

    # Exp B Train: Exp A train rows + PT rows from overlap_domains + PT rows from pt_train_exclusive_doms
    b_train_doms = train_doms | pt_train_exclusive_doms
    b_train_rows = [dict(r, split="train") for r in a_train_rows]
    for d in overlap_domains:
        b_train_rows.extend([dict(r, split="train") for r in domain_to_pt_rows[d]])
    for d in pt_train_exclusive_doms:
        b_train_rows.extend([dict(r, split="train") for r in domain_to_pt_rows[d]])

    # Exp B Val: Exactly Exp A val rows
    b_val_doms = set(val_doms)
    b_val_rows = [dict(r, split="val") for r in a_val_rows]

    # Exp B Test: Exp A test rows + 522 dropbox rows from PT-only
    b_test_doms = set(test_doms)
    b_test_rows = [dict(r, split="test") for r in a_test_rows]
    for d in FORCED_TEST_DOMAINS:
        b_test_rows.extend([dict(r, split="test") for r in domain_to_pt_rows[d]])

    # Exp B PT Eval: PT rows from pt_eval_exclusive_doms
    b_pt_eval_doms = set(pt_eval_exclusive_doms)
    b_pt_eval_rows = [dict(r, split="pt_eval") for d in pt_eval_exclusive_doms for r in domain_to_pt_rows[d]]

    # Verify domain isolation in Exp B
    assert len(b_train_doms & b_val_doms) == 0, "Exp B Train & Val domain overlap detected!"
    assert len(b_train_doms & b_test_doms) == 0, "Exp B Train & Test domain overlap detected!"
    assert len(b_train_doms & b_pt_eval_doms) == 0, "Exp B Train & PT Eval domain overlap detected!"
    assert len(b_val_doms & b_test_doms) == 0, "Exp B Val & Test domain overlap detected!"
    assert len(b_val_doms & b_pt_eval_doms) == 0, "Exp B Val & PT Eval domain overlap detected!"
    assert len(b_test_doms & b_pt_eval_doms) == 0, "Exp B Test & PT Eval domain overlap detected!"

    total_b_rows = len(b_train_rows) + len(b_val_rows) + len(b_test_rows) + len(b_pt_eval_rows)
    assert total_b_rows == 154872, f"Exp B total row mismatch! Got {total_b_rows}"

    # Verify all 635 rows from forced test domains are in test holdout
    mixed_in_test = sum(1 for r in b_test_rows if r["registered_domain"] in FORCED_TEST_DOMAINS)
    assert mixed_in_test == 635, f"Expected 635 mixed-label rows in test, got {mixed_in_test}"

    # Write split files (columns: url, label, registered_domain, split)
    fieldnames = ["url", "label", "registered_domain", "split"]
    manifests: dict[str, list[dict[str, Any]]] = {
        "experiment_a_train.csv": a_train_rows,
        "experiment_a_val.csv": a_val_rows,
        "experiment_a_test.csv": a_test_rows,
        "experiment_b_train.csv": b_train_rows,
        "experiment_b_val.csv": b_val_rows,
        "experiment_b_test.csv": b_test_rows,
        "experiment_b_pt_eval.csv": b_pt_eval_rows,
    }

    for filename, rows in manifests.items():
        file_path = out_splits / filename
        with open(file_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)

    # Compute statistics
    stats_a = {
        "train": _calculate_partition_stats("train", a_train_rows, train_doms, 115231),
        "val": _calculate_partition_stats("val", a_val_rows, val_doms, 115231),
        "test": _calculate_partition_stats("test", a_test_rows, test_doms, 115231),
    }

    stats_b = {
        "train": _calculate_partition_stats("train", b_train_rows, b_train_doms, 154872),
        "val": _calculate_partition_stats("val", b_val_rows, b_val_doms, 154872),
        "test": _calculate_partition_stats("test", b_test_rows, b_test_doms, 154872),
        "pt_eval": _calculate_partition_stats("pt_eval", b_pt_eval_rows, b_pt_eval_doms, 154872),
    }

    result = SplitResult(
        random_seed=random_seed,
        experiment_a=stats_a,
        experiment_b=stats_b,
        domain_overlaps_a={
            "train_val": len(train_doms & val_doms),
            "train_test": len(train_doms & test_doms),
            "val_test": len(val_doms & test_doms),
        },
        domain_overlaps_b={
            "train_val": len(b_train_doms & b_val_doms),
            "train_test": len(b_train_doms & b_test_doms),
            "train_pt_eval": len(b_train_doms & b_pt_eval_doms),
            "val_test": len(b_val_doms & b_test_doms),
            "val_pt_eval": len(b_val_doms & b_pt_eval_doms),
            "test_pt_eval": len(b_test_doms & b_pt_eval_doms),
        },
        common_test_domains_count=len(test_doms),
        mixed_label_test_rows_count=mixed_in_test,
    )

    # Write summary JSON report
    summary_path = out_proc / "split_summary_report.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "random_seed": result.random_seed,
                "common_test_domains_count": result.common_test_domains_count,
                "mixed_label_test_rows_count": result.mixed_label_test_rows_count,
                "domain_isolation_checks": {
                    "experiment_a": result.domain_overlaps_a,
                    "experiment_b": result.domain_overlaps_b,
                },
                "experiment_a": {k: asdict(v) for k, v in result.experiment_a.items()},
                "experiment_b": {k: asdict(v) for k, v in result.experiment_b.items()},
                "evaluation_notes": {
                    "common_holdout": "The test partitions of Experiment A (16,409 rows) and Experiment B (16,931 rows) share identical registered domains (13,817 domains). This enables fair side-by-side generalization comparison.",
                    "pt_eval_metrics": "The pt_eval partition contains 4,235 phishing-only URLs from 3,474 exclusive PhishTank domains. Only Recall and False-Negative Rate are to be reported (per confirmed user instruction), as precision and ROC-AUC are undefined without legitimate URL counterparts.",
                    "mixed_label_allocation": "All 635 rows from the 3 genuine mixed-label domains (www.dropbox.com: 631, matsuniversity.ac.in: 2, pb.gov.br: 2) are allocated exclusively to the test holdout per user instruction.",
                },
            },
            f,
            indent=2,
        )

    return result
