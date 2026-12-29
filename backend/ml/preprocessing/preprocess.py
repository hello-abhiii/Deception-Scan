"""
Data preprocessing & leakage-safe splitting for Deception Scan.

Reads raw PhiUSIIL_Phishing_URL_Dataset.csv (only URL + label columns),
normalizes URLs and labels (1 = phishing, 0 = legitimate), removes invalid
and duplicate URLs, extracts shared lexical features, and splits using
StratifiedGroupKFold grouped by registered domain (eTLD+1) so the same domain
cannot appear in both training and test sets.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from ml.features.url_features import (
    FEATURE_NAMES,
    extract_url_features,
    normalize_url,
    registered_domain_of,
)

DATASETS_DIR = Path(__file__).resolve().parent.parent / "datasets"
EVALUATION_DIR = Path(__file__).resolve().parent.parent / "evaluation"
RAW_CSV_PATH = DATASETS_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
PROCESSED_TRAIN_PATH = DATASETS_DIR / "processed_train.parquet"
PROCESSED_TEST_PATH = DATASETS_DIR / "processed_test.parquet"
DATASET_REPORT_PATH = EVALUATION_DIR / "dataset_report.json"


def _detect_columns(df: pd.DataFrame) -> tuple[str, str]:
    cols_lower = {c.lower().strip(): c for c in df.columns}
    url_col = cols_lower.get("url")
    label_col = cols_lower.get("label") or cols_lower.get("target") or cols_lower.get("class")
    if not url_col or not label_col:
        raise ValueError(f"Expected URL and label columns in dataset; found: {list(df.columns)[:10]}")
    return url_col, label_col


def preprocess_dataset(
    raw_csv_path: Path = RAW_CSV_PATH,
    max_samples: int | None = None,
    invert_phiusiil_labels: bool = True,
    random_state: int = 42,
) -> dict[str, Any]:
    """
    Clean, normalize, extract features, and create leakage-free train/test splits.
    Returns summary metadata dictionary.
    """
    if not raw_csv_path.exists():
        raise FileNotFoundError(
            f"Raw dataset not found at {raw_csv_path}. "
            "See backend/ml/datasets/README.md for download instructions."
        )

    raw_df = pd.read_csv(raw_csv_path, usecols=lambda c: c.lower().strip() in {"url", "label", "target", "class"})
    url_col, label_col = _detect_columns(raw_df)

    initial_rows = int(len(raw_df))
    df = raw_df[[url_col, label_col]].rename(columns={url_col: "raw_url", label_col: "raw_label"})

    # Drop missing
    df = df.dropna(subset=["raw_url", "raw_label"]).copy()
    after_dropna = int(len(df))

    # Normalize labels: in PhiUSIIL, original 1 = legitimate, 0 = phishing.
    df["raw_label"] = pd.to_numeric(df["raw_label"], errors="coerce")
    df = df.dropna(subset=["raw_label"]).copy()
    df["raw_label"] = df["raw_label"].astype(int)
    df = df[df["raw_label"].isin([0, 1])].copy()

    if invert_phiusiil_labels:
        # 1 = phishing, 0 = legitimate
        df["target"] = 1 - df["raw_label"]
    else:
        df["target"] = df["raw_label"]

    # Normalize URLs & drop invalid ones
    normalized_urls: list[str | None] = []
    for u in df["raw_url"].astype(str):
        try:
            normalized_urls.append(normalize_url(u))
        except ValueError:
            normalized_urls.append(None)

    df["url"] = normalized_urls
    df = df.dropna(subset=["url"]).copy()
    after_valid_url = int(len(df))

    # Deduplicate exact normalized URLs (keep first occurrence after checking label conflicts)
    conflict_count = int(
        (df.groupby("url")["target"].nunique() > 1).sum()
    )
    if conflict_count > 0:
        conflicting_urls = df.groupby("url")["target"].nunique()
        conflicting_urls = conflicting_urls[conflicting_urls > 1].index
        df = df[~df["url"].isin(conflicting_urls)].copy()

    df = df.drop_duplicates(subset=["url"], keep="first").copy()
    after_dedup = int(len(df))

    # Optional stratified subsample for faster iteration (default: full dataset)
    if max_samples is not None and len(df) > max_samples:
        sampled_indices: list[int] = []
        rng = np.random.default_rng(random_state)
        for _, grp in df.groupby("target"):
            n_take = max(1, int(round(max_samples * len(grp) / len(df))))
            n_take = min(n_take, len(grp))
            chosen = rng.choice(grp.index.to_numpy(), size=n_take, replace=False)
            sampled_indices.extend(chosen.tolist())
        df = df.loc[sorted(sampled_indices)].copy().reset_index(drop=True)

    # Compute domain group for leakage prevention
    df["domain_group"] = [registered_domain_of(u) for u in df["url"]]
    # Remove any rows where domain group failed
    df = df[df["domain_group"] != ""].copy().reset_index(drop=True)

    # Extract shared lexical features
    feature_rows = [extract_url_features(u) for u in df["url"]]
    features_df = pd.DataFrame(feature_rows, columns=FEATURE_NAMES, dtype=np.float32)

    combined = pd.concat(
        [df[["url", "domain_group", "target"]].reset_index(drop=True), features_df],
        axis=1,
    )

    # 80/20 StratifiedGroupKFold split (5 folds -> pick fold 0 as held-out test set)
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=random_state)
    train_idx, test_idx = next(sgkf.split(combined, combined["target"], groups=combined["domain_group"]))

    train_df = combined.iloc[train_idx].reset_index(drop=True)
    test_df = combined.iloc[test_idx].reset_index(drop=True)

    # Verify zero domain overlap and zero URL overlap
    domain_overlap = len(set(train_df["domain_group"]).intersection(set(test_df["domain_group"])))
    url_overlap = len(set(train_df["url"]).intersection(set(test_df["url"])))

    DATASETS_DIR.mkdir(parents=True, exist_ok=True)
    EVALUATION_DIR.mkdir(parents=True, exist_ok=True)

    train_df.to_parquet(PROCESSED_TRAIN_PATH, index=False) if _has_parquet() else train_df.to_csv(
        DATASETS_DIR / "processed_train.csv", index=False
    )
    test_df.to_parquet(PROCESSED_TEST_PATH, index=False) if _has_parquet() else test_df.to_csv(
        DATASETS_DIR / "processed_test.csv", index=False
    )

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_name": "PhiUSIIL Phishing URL Dataset",
        "source": "UCI Machine Learning Repository (ID: 967)",
        "source_url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website",
        "license": "CC BY 4.0",
        "label_convention": "normalized: 1 = phishing, 0 = legitimate (inverted from original PhiUSIIL encoding)",
        "raw_rows": initial_rows,
        "after_dropna": after_dropna,
        "after_valid_url": after_valid_url,
        "conflicting_duplicate_urls_removed": conflict_count,
        "after_dedup": after_dedup,
        "final_rows": int(len(combined)),
        "class_distribution": {
            "phishing_1": int((combined["target"] == 1).sum()),
            "legitimate_0": int((combined["target"] == 0).sum()),
            "phishing_ratio": round(float((combined["target"] == 1).mean()), 4),
        },
        "split_strategy": "StratifiedGroupKFold (5 folds, fold 0 = test) grouped by registered domain (eTLD+1)",
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "train_phishing_ratio": round(float((train_df["target"] == 1).mean()), 4),
        "test_phishing_ratio": round(float((test_df["target"] == 1).mean()), 4),
        "unique_domains_train": int(train_df["domain_group"].nunique()),
        "unique_domains_test": int(test_df["domain_group"].nunique()),
        "domain_overlap_count": int(domain_overlap),
        "url_overlap_count": int(url_overlap),
        "feature_count": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "storage_format": "parquet" if _has_parquet() else "csv",
    }

    DATASET_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _has_parquet() -> bool:
    try:
        import pyarrow  # noqa: F401
        return True
    except ImportError:
        return False


if __name__ == "__main__":
    summary = preprocess_dataset()
    print(json.dumps(summary, indent=2))
