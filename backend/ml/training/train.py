"""
Multi-model training, evaluation, comparison, and artifact persistence
for Deception Scan.

Compares:
  1. Logistic Regression (StandardScaler + balanced class weight)
  2. Random Forest
  3. XGBoost (XGBClassifier)
  4. HistGradientBoostingClassifier (scikit-learn)

Selects the winning model using a documented phishing-sensitive composite
criterion emphasizing F1, Recall, PR-AUC, and Precision — NOT raw accuracy alone.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from ml.features.url_features import FEATURE_DESCRIPTIONS, FEATURE_NAMES  # noqa: E402

try:
    from xgboost import XGBClassifier

    HAS_XGBOOST = True
except ImportError:  # pragma: no cover
    XGBClassifier = None  # type: ignore[assignment]
    HAS_XGBOOST = False

try:
    import shap  # noqa: F401

    HAS_SHAP = True
except ImportError:  # pragma: no cover
    HAS_SHAP = False

ML_ROOT = Path(__file__).resolve().parent.parent
DATASETS_DIR = ML_ROOT / "datasets"
EVALUATION_DIR = ML_ROOT / "evaluation"
SAVED_MODELS_DIR = ML_ROOT / "saved_models"
DATASET_REPORT_PATH = EVALUATION_DIR / "dataset_report.json"

MODEL_VERSION = "1.0.0"


def _load_splits() -> tuple[pd.DataFrame, pd.DataFrame]:
    pq_train = DATASETS_DIR / "processed_train.parquet"
    pq_test = DATASETS_DIR / "processed_test.parquet"
    csv_train = DATASETS_DIR / "processed_train.csv"
    csv_test = DATASETS_DIR / "processed_test.csv"

    if pq_train.exists() and pq_test.exists():
        return pd.read_parquet(pq_train), pd.read_parquet(pq_test)
    if csv_train.exists() and csv_test.exists():
        return pd.read_csv(csv_train), pd.read_csv(csv_test)
    raise FileNotFoundError(
        "Processed train/test splits not found. Run `python -m ml.preprocessing.preprocess` first."
    )


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(fp + tn, 1))
    fnr = float(fn / max(fn + tp, 1))
    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred, zero_division=0))
    rec = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    roc_auc = float(roc_auc_score(y_true, y_prob))
    pr_auc = float(average_precision_score(y_true, y_prob))
    # Phishing-sensitive selection score (prioritizes F1 & Recall over raw accuracy)
    selection_score = 0.45 * f1 + 0.30 * rec + 0.15 * pr_auc + 0.10 * prec

    return {
        "accuracy": round(acc, 5),
        "precision": round(prec, 5),
        "recall": round(rec, 5),
        "f1_score": round(f1, 5),
        "roc_auc": round(roc_auc, 5),
        "pr_auc": round(pr_auc, 5),
        "false_positive_rate": round(fpr, 5),
        "false_negative_rate": round(fnr, 5),
        "selection_score": round(selection_score, 5),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }


def _build_models(scale_pos_weight: float, random_state: int = 42) -> dict[str, Any]:
    models: dict[str, Any] = {
        "logistic_regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        C=1.0,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=200,
            max_depth=18,
            min_samples_leaf=4,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=random_state,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=250,
            learning_rate=0.06,
            max_depth=10,
            class_weight="balanced",
            random_state=random_state,
        ),
    }
    if HAS_XGBOOST and XGBClassifier is not None:
        models["xgboost"] = XGBClassifier(
            n_estimators=300,
            max_depth=7,
            learning_rate=0.06,
            subsample=0.85,
            colsample_bytree=0.85,
            scale_pos_weight=scale_pos_weight,
            eval_metric="logloss",
            n_jobs=-1,
            random_state=random_state,
            tree_method="hist",
        )
    return models


def _plot_comparison(results: dict[str, dict[str, Any]], out_path: Path) -> None:
    names = list(results.keys())
    metrics = ["accuracy", "precision", "recall", "f1_score", "roc_auc", "pr_auc"]
    x = np.arange(len(names))
    width = 0.13

    fig, ax = plt.subplots(figsize=(11, 5.2), facecolor="#0b1020")
    ax.set_facecolor("#0f172a")
    colors = ["#38bdf8", "#818cf8", "#22c55e", "#f59e0b", "#a78bfa", "#2dd4bf"]

    for idx, m in enumerate(metrics):
        vals = [results[n][m] for n in names]
        ax.bar(x + (idx - 2.5) * width, vals, width, label=m.replace("_", " ").title(), color=colors[idx])

    ax.set_xticks(x)
    ax.set_xticklabels([n.replace("_", " ").title() for n in names], color="#e2e8f0")
    ax.set_ylim(0.5, 1.02)
    ax.set_ylabel("Score", color="#cbd5e1")
    ax.set_title("Model Comparison on Held-Out Domain-Grouped Test Set", color="#f8fafc", fontsize=13, pad=12)
    ax.tick_params(colors="#cbd5e1")
    ax.grid(axis="y", color="#1e293b", linestyle="--", linewidth=0.8)
    ax.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#e2e8f0", ncol=3, loc="lower center")
    for spine in ax.spines.values():
        spine.set_color("#334155")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150, facecolor=fig.get_facecolor())
    plt.close(fig)


def _plot_confusion_matrix(cm: dict[str, int], model_name: str, out_path: Path) -> None:
    mat = np.array([[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]])
    fig, ax = plt.subplots(figsize=(5.5, 4.8), facecolor="#0b1020")
    ax.set_facecolor("#0f172a")
    im = ax.imshow(mat, cmap="Blues")
    cbar = fig.colorbar(im, ax=ax)
    cbar.ax.yaxis.set_tick_params(color="#cbd5e1")
    plt.setp(plt.getp(cbar.ax.axes, "yticklabels"), color="#cbd5e1")

    labels = ["Legitimate (0)", "Phishing (1)"]
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(labels, color="#e2e8f0")
    ax.set_yticklabels(labels, color="#e2e8f0")
    ax.set_xlabel("Predicted Label", color="#cbd5e1")
    ax.set_ylabel("True Label", color="#cbd5e1")
    ax.set_title(f"Confusion Matrix — {model_name.replace('_', ' ').title()}", color="#f8fafc", pad=12)

    thresh = mat.max() / 2.0
    for i in range(2):
        for j in range(2):
            ax.text(
                j,
                i,
                f"{mat[i, j]:,}",
                ha="center",
                va="center",
                color="#0b1020" if mat[i, j] > thresh else "#f8fafc",
                fontsize=12,
                fontweight="bold",
            )
    fig.tight_layout()
    fig.savefig(out_path, dpi=150, facecolor=fig.get_facecolor())
    plt.close(fig)


def _plot_roc_pr(
    curves: dict[str, dict[str, Any]], out_path: Path
) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.8), facecolor="#0b1020")
    colors = ["#38bdf8", "#22c55e", "#a78bfa", "#f59e0b"]

    for ax in axes:
        ax.set_facecolor("#0f172a")
        ax.tick_params(colors="#cbd5e1")
        ax.grid(color="#1e293b", linestyle="--", linewidth=0.8)
        for spine in ax.spines.values():
            spine.set_color("#334155")

    for idx, (name, c) in enumerate(curves.items()):
        col = colors[idx % len(colors)]
        label_name = name.replace("_", " ").title()
        axes[0].plot(c["fpr"], c["tpr"], color=col, linewidth=2, label=f"{label_name} (AUC={c['roc_auc']:.4f})")
        axes[1].plot(c["recall"], c["precision"], color=col, linewidth=2, label=f"{label_name} (AP={c['pr_auc']:.4f})")

    axes[0].plot([0, 1], [0, 1], linestyle=":", color="#64748b", linewidth=1.2)
    axes[0].set_title("ROC Curve (Test Set)", color="#f8fafc")
    axes[0].set_xlabel("False Positive Rate", color="#cbd5e1")
    axes[0].set_ylabel("True Positive Rate", color="#cbd5e1")
    axes[0].legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#e2e8f0", fontsize=8.5)

    axes[1].set_title("Precision-Recall Curve (Test Set)", color="#f8fafc")
    axes[1].set_xlabel("Recall", color="#cbd5e1")
    axes[1].set_ylabel("Precision", color="#cbd5e1")
    axes[1].legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#e2e8f0", fontsize=8.5)

    fig.tight_layout()
    fig.savefig(out_path, dpi=150, facecolor=fig.get_facecolor())
    plt.close(fig)


def _extract_global_feature_importance(model: Any) -> dict[str, float]:
    raw_imp: np.ndarray | None = None
    if hasattr(model, "feature_importances_"):
        raw_imp = np.asarray(model.feature_importances_, dtype=float)
    elif isinstance(model, Pipeline) and hasattr(model.named_steps.get("clf"), "coef_"):
        raw_imp = np.abs(np.asarray(model.named_steps["clf"].coef_[0], dtype=float))

    if raw_imp is None or len(raw_imp) != len(FEATURE_NAMES):
        return {name: 0.0 for name in FEATURE_NAMES}

    total = float(raw_imp.sum()) or 1.0
    pairs = {name: round(float(val / total), 6) for name, val in zip(FEATURE_NAMES, raw_imp)}
    return dict(sorted(pairs.items(), key=lambda kv: kv[1], reverse=True))


def _plot_feature_importance(importances: dict[str, float], model_name: str, out_path: Path) -> None:
    top_items = list(importances.items())[:15][::-1]
    labels = [k for k, _ in top_items]
    vals = [v for _, v in top_items]

    fig, ax = plt.subplots(figsize=(9, 5.5), facecolor="#0b1020")
    ax.set_facecolor("#0f172a")
    ax.barh(labels, vals, color="#38bdf8")
    ax.set_title(f"Top 15 Global Feature Importances — {model_name.replace('_', ' ').title()}", color="#f8fafc", pad=12)
    ax.set_xlabel("Normalized Importance", color="#cbd5e1")
    ax.tick_params(colors="#e2e8f0")
    ax.grid(axis="x", color="#1e293b", linestyle="--", linewidth=0.8)
    for spine in ax.spines.values():
        spine.set_color("#334155")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150, facecolor=fig.get_facecolor())
    plt.close(fig)


def train_and_evaluate() -> dict[str, Any]:
    EVALUATION_DIR.mkdir(parents=True, exist_ok=True)
    SAVED_MODELS_DIR.mkdir(parents=True, exist_ok=True)

    train_df, test_df = _load_splits()
    X_train = train_df[FEATURE_NAMES].astype(np.float32)
    y_train = train_df["target"].astype(int).to_numpy()
    X_test = test_df[FEATURE_NAMES].astype(np.float32)
    y_test = test_df["target"].astype(int).to_numpy()

    n_pos = int((y_train == 1).sum())
    n_neg = int((y_train == 0).sum())
    scale_pos_weight = float(n_neg / max(n_pos, 1))

    models = _build_models(scale_pos_weight=scale_pos_weight)
    fitted_models: dict[str, Any] = {}
    results: dict[str, dict[str, Any]] = {}
    curve_data: dict[str, dict[str, Any]] = {}

    for name, estimator in models.items():
        print(f"Training {name}...")
        estimator.fit(X_train, y_train)
        y_prob = estimator.predict_proba(X_test)[:, 1]
        y_pred = (y_prob >= 0.5).astype(int)

        metrics = _compute_metrics(y_test, y_pred, y_prob)
        fitted_models[name] = estimator
        results[name] = metrics

        fpr, tpr, _ = roc_curve(y_test, y_prob)
        prec_c, rec_c, _ = precision_recall_curve(y_test, y_prob)
        # Downsample curves slightly for compact JSON/plotting
        step_roc = max(1, len(fpr) // 250)
        step_pr = max(1, len(prec_c) // 250)
        curve_data[name] = {
            "fpr": fpr[::step_roc].round(5).tolist(),
            "tpr": tpr[::step_roc].round(5).tolist(),
            "precision": prec_c[::step_pr].round(5).tolist(),
            "recall": rec_c[::step_pr].round(5).tolist(),
            "roc_auc": metrics["roc_auc"],
            "pr_auc": metrics["pr_auc"],
        }
        print(
            f"  -> acc={metrics['accuracy']:.4f} prec={metrics['precision']:.4f} "
            f"rec={metrics['recall']:.4f} f1={metrics['f1_score']:.4f} "
            f"roc_auc={metrics['roc_auc']:.4f} pr_auc={metrics['pr_auc']:.4f} "
            f"score={metrics['selection_score']:.4f}"
        )

    best_name = max(results.keys(), key=lambda n: results[n]["selection_score"])
    best_model = fitted_models[best_name]
    best_metrics = results[best_name]
    print(f"\nSelected best model: {best_name} (selection_score={best_metrics['selection_score']:.4f})")

    # Global feature importance (compute from best model; fallback to RF if HGB lacks attribute)
    feature_importances = _extract_global_feature_importance(best_model)
    if all(v == 0.0 for v in feature_importances.values()) and "random_forest" in fitted_models:
        feature_importances = _extract_global_feature_importance(fitted_models["random_forest"])

    # Generate plots
    _plot_comparison(results, EVALUATION_DIR / "model_comparison.png")
    _plot_confusion_matrix(best_metrics["confusion_matrix"], best_name, EVALUATION_DIR / "confusion_matrix.png")
    _plot_roc_pr(curve_data, EVALUATION_DIR / "roc_pr_curves.png")
    _plot_feature_importance(feature_importances, best_name, EVALUATION_DIR / "feature_importance.png")

    # Save winning model + background sample stats for explainability fallback
    model_path = SAVED_MODELS_DIR / "phishing_model.joblib"
    joblib.dump(best_model, model_path)

    feature_config = {
        "feature_names": FEATURE_NAMES,
        "feature_descriptions": FEATURE_DESCRIPTIONS,
        "feature_count": len(FEATURE_NAMES),
        "feature_means": {col: round(float(X_train[col].mean()), 6) for col in FEATURE_NAMES},
        "feature_stds": {col: round(float(X_train[col].std() or 1.0), 6) for col in FEATURE_NAMES},
    }
    (SAVED_MODELS_DIR / "feature_config.json").write_text(json.dumps(feature_config, indent=2), encoding="utf-8")

    dataset_summary: dict[str, Any] = {}
    if DATASET_REPORT_PATH.exists():
        dataset_summary = json.loads(DATASET_REPORT_PATH.read_text(encoding="utf-8"))

    trained_at = datetime.now(timezone.utc).isoformat()
    metadata = {
        "model_name": best_name,
        "model_display_name": best_name.replace("_", " ").title(),
        "model_version": MODEL_VERSION,
        "model_file": model_path.name,
        "trained_at": trained_at,
        "selection_criterion": "0.45 * F1 + 0.30 * Recall + 0.15 * PR-AUC + 0.10 * Precision (prioritizes phishing detection quality over raw accuracy)",
        "shap_available": HAS_SHAP,
        "xgboost_available": HAS_XGBOOST,
        "metrics": best_metrics,
        "all_models": results,
        "top_features": dict(list(feature_importances.items())[:20]),
        "feature_count": len(FEATURE_NAMES),
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "dataset": {
            "name": dataset_summary.get("dataset_name", "PhiUSIIL Phishing URL Dataset"),
            "source": dataset_summary.get("source", "UCI Machine Learning Repository (ID: 967)"),
            "source_url": dataset_summary.get("source_url", "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset"),
            "license": dataset_summary.get("license", "CC BY 4.0"),
            "final_rows": dataset_summary.get("final_rows"),
            "class_distribution": dataset_summary.get("class_distribution"),
            "split_strategy": dataset_summary.get("split_strategy"),
            "domain_overlap_count": dataset_summary.get("domain_overlap_count"),
            "url_overlap_count": dataset_summary.get("url_overlap_count"),
        },
        "classification_thresholds": {
            "safe_max_risk": 34,
            "suspicious_max_risk": 64,
            "phishing_min_risk": 65,
        },
    }
    (SAVED_MODELS_DIR / "model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    eval_report = {
        "generated_at": trained_at,
        "model_version": MODEL_VERSION,
        "selected_model": best_name,
        "selection_criterion": metadata["selection_criterion"],
        "models": results,
        "curves": curve_data,
        "feature_importances": feature_importances,
        "dataset": metadata["dataset"],
    }
    (EVALUATION_DIR / "evaluation_report.json").write_text(json.dumps(eval_report, indent=2), encoding="utf-8")

    return metadata


if __name__ == "__main__":
    train_and_evaluate()
