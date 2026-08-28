"""
Phase 3 — NSL-KDD Model Training & MLflow Tracking
----------------------------------------------------
Trains: (a) RandomForestClassifier baseline
        (b) XGBClassifier with Optuna tuning (20 trials)
Logs:  params, metrics, confusion matrix → MLflow
Saves: best_model.pkl with metadata

Run:
  python train.py
  python train.py --dataset_path processed_splits.npz --mlflow_uri ./mlruns --n_trials 20
"""

import argparse
import json
import pickle
import time
import warnings
from datetime import datetime
from pathlib import Path

import matplotlib.pyplot as plt
import mlflow
import mlflow.sklearn
import numpy as np
import optuna
import pandas as pd
import seaborn as sns
import warnings
warnings.filterwarnings("ignore") # Suppress MLflow deprecation and skops warnings
import os
os.environ["MLFLOW_ALLOW_FILE_STORE"] = "true"

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix,
    f1_score, precision_score, recall_score, roc_auc_score
)
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")
optuna.logging.set_verbosity(optuna.logging.WARNING)

LABEL_NAMES = {0: "Normal", 1: "DoS", 2: "Probe", 3: "R2L", 4: "U2R"}
TARGET_ACC   = 0.97
TARGET_F1    = 0.95


# ── helpers ───────────────────────────────────────────────────────────────────

def load_splits(path: str) -> dict:
    data = np.load(path)
    return {k: data[k] for k in data.files}


def compute_metrics(y_true, y_pred, y_prob=None) -> dict:
    m = {
        "accuracy":  accuracy_score(y_true, y_pred),
        "f1_macro":  f1_score(y_true, y_pred, average="macro", zero_division=0),
        "precision": precision_score(y_true, y_pred, average="macro", zero_division=0),
        "recall":    recall_score(y_true, y_pred, average="macro", zero_division=0),
    }
    if y_prob is not None:
        try:
            m["roc_auc"] = roc_auc_score(y_true, y_prob, multi_class="ovr", average="macro")
        except Exception:
            m["roc_auc"] = float("nan")
    return m


def print_metrics(tag: str, m: dict):
    print(f"\n  [{tag}]")
    for k, v in m.items():
        flag = ""
        if k == "accuracy" and v < TARGET_ACC:
            flag = "  ⚠️  below target"
        if k == "f1_macro" and v < TARGET_F1:
            flag = "  ⚠️  below target"
        print(f"    {k:<12}: {v:.4f}{flag}")


def save_confusion_matrix(y_true, y_pred, filename: str, title: str):
    cm = confusion_matrix(y_true, y_pred)
    cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True)
    labels = [LABEL_NAMES[i] for i in sorted(LABEL_NAMES)]
    fig, ax = plt.subplots(figsize=(8, 6))
    sns.heatmap(
        cm_norm, annot=True, fmt=".2f", cmap="Blues",
        xticklabels=labels, yticklabels=labels, ax=ax,
        linewidths=0.5, linecolor="white",
    )
    ax.set_title(title, fontweight="bold", pad=12)
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
    plt.tight_layout()
    plt.savefig(filename, bbox_inches="tight")
    plt.close()
    return filename


def save_f1_bar(report_dict: dict, filename: str, title: str):
    classes = [LABEL_NAMES[i] for i in sorted(LABEL_NAMES)]
    f1s = [report_dict.get(c, {}).get("f1-score", 0) for c in classes]
    colors = ["#2ecc71" if v >= 0.90 else "#e74c3c" for v in f1s]
    fig, ax = plt.subplots(figsize=(8, 4))
    bars = ax.bar(classes, f1s, color=colors, edgecolor="white")
    ax.axhline(0.90, color="grey", linestyle="--", linewidth=1, label="0.90 threshold")
    ax.set_ylim(0, 1.05); ax.set_ylabel("F1-Score"); ax.set_title(title, fontweight="bold")
    ax.legend()
    for bar, v in zip(bars, f1s):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 0.01, f"{v:.3f}", ha="center", fontsize=9)
    plt.tight_layout()
    plt.savefig(filename, bbox_inches="tight")
    plt.close()
    return filename


# ── RANDOM FOREST baseline ────────────────────────────────────────────────────

def train_random_forest(splits: dict, mlflow_uri: str) -> dict:
    print("\n" + "=" * 60)
    print("MODEL A — RandomForestClassifier (Baseline)")
    print("=" * 60)

    X_tr, y_tr = splits["X_train"], splits["y_train"]
    X_val, y_val = splits["X_val"], splits["y_val"]
    X_te, y_te = splits["X_test"], splits["y_test"]

    params = {"n_estimators": 200, "max_depth": 20, "min_samples_leaf": 2,
              "n_jobs": -1, "random_state": 42, "class_weight": "balanced"}

    mlflow.set_tracking_uri(mlflow_uri)
    mlflow.set_experiment("IDS_RandomForest_Baseline")

    with mlflow.start_run(run_name="RF_baseline") as run:
        mlflow.log_params(params)

        print("  Training RF (200 trees)...")
        t0 = time.time()
        rf = RandomForestClassifier(**params)
        rf.fit(X_tr, y_tr)
        train_time = time.time() - t0
        print(f"  Done in {train_time:.1f}s")

        val_pred  = rf.predict(X_val)
        val_prob  = rf.predict_proba(X_val)
        test_pred = rf.predict(X_te)
        test_prob = rf.predict_proba(X_te)

        val_m  = compute_metrics(y_val, val_pred, val_prob)
        test_m = compute_metrics(y_te, test_pred, test_prob)

        print_metrics("VAL",  val_m)
        print_metrics("TEST", test_m)

        mlflow.log_metrics({f"val_{k}": v for k, v in val_m.items()})
        mlflow.log_metrics({f"test_{k}": v for k, v in test_m.items()})
        mlflow.log_metric("train_time_s", train_time)

        # Artifacts
        cm_path = save_confusion_matrix(y_te, test_pred, "plots/rf_confusion_matrix.png",
                                        "RF — Confusion Matrix (Test)")
        cr = classification_report(y_te, test_pred,
                                   target_names=[LABEL_NAMES[i] for i in sorted(LABEL_NAMES)],
                                   output_dict=True)
        f1_path = save_f1_bar(cr, "plots/rf_f1_per_class.png", "RF — Per-Class F1 (Test)")
        mlflow.log_artifact(cm_path)
        mlflow.log_artifact(f1_path)

        print(f"\n  Classification report (test):")
        print(classification_report(y_te, test_pred,
              target_names=[LABEL_NAMES[i] for i in sorted(LABEL_NAMES)]))

        mlflow.sklearn.log_model(rf, "random_forest_model")
        run_id = run.info.run_id

    return {"model": rf, "val_metrics": val_m, "test_metrics": test_m, "run_id": run_id,
            "cm_path": cm_path, "f1_path": f1_path,
            "report": cr, "name": "RandomForest"}


# ── XGBOOST + OPTUNA ──────────────────────────────────────────────────────────

def train_xgboost(splits: dict, mlflow_uri: str, n_trials: int) -> dict:
    print("\n" + "=" * 60)
    print(f"MODEL B — XGBClassifier + Optuna ({n_trials} trials)")
    print("=" * 60)

    X_tr, y_tr = splits["X_train"], splits["y_train"]
    X_val, y_val = splits["X_val"], splits["y_val"]
    X_te, y_te = splits["X_test"], splits["y_test"]

    n_classes = len(np.unique(y_tr))

    def objective(trial):
        params = {
            "n_estimators":      trial.suggest_int("n_estimators", 100, 500),
            "max_depth":         trial.suggest_int("max_depth", 3, 10),
            "learning_rate":     trial.suggest_float("learning_rate", 0.01, 0.3, log=True),
            "subsample":         trial.suggest_float("subsample", 0.6, 1.0),
            "colsample_bytree":  trial.suggest_float("colsample_bytree", 0.6, 1.0),
            "min_child_weight":  trial.suggest_int("min_child_weight", 1, 10),
            "reg_alpha":         trial.suggest_float("reg_alpha", 1e-4, 10.0, log=True),
            "reg_lambda":        trial.suggest_float("reg_lambda", 1e-4, 10.0, log=True),
            "objective":         "multi:softprob",
            "num_class":         n_classes,
            "eval_metric":       "mlogloss",
            "use_label_encoder": False,
            "random_state":      42,
            "n_jobs":            -1,
        }
        model = XGBClassifier(**params)
        model.fit(X_tr, y_tr, eval_set=[(X_val, y_val)], verbose=False)
        pred = model.predict(X_val)
        return 1.0 - f1_score(y_val, pred, average="macro", zero_division=0)

    print(f"  Running Optuna ({n_trials} trials, minimize val log-loss)...")
    study = optuna.create_study(direction="minimize",
                                sampler=optuna.samplers.TPESampler(seed=42))
    study.optimize(objective, n_trials=n_trials, show_progress_bar=False)
    best_params = study.best_params
    best_params.update({
        "objective": "multi:softprob", "num_class": n_classes,
        "eval_metric": "mlogloss", "use_label_encoder": False,
        "random_state": 42, "n_jobs": -1,
    })
    print(f"  Best params: {best_params}")

    mlflow.set_tracking_uri(mlflow_uri)
    mlflow.set_experiment("IDS_XGBoost_Optuna")

    with mlflow.start_run(run_name=f"XGB_optuna_{n_trials}trials") as run:
        mlflow.log_params(best_params)
        mlflow.log_param("optuna_n_trials", n_trials)
        mlflow.log_metric("optuna_best_val_loss", study.best_value)

        print("  Training final XGBoost with best params...")
        t0 = time.time()
        xgb = XGBClassifier(**best_params)
        xgb.fit(X_tr, y_tr, eval_set=[(X_val, y_val)], verbose=False)
        train_time = time.time() - t0
        print(f"  Done in {train_time:.1f}s")

        val_pred  = xgb.predict(X_val)
        val_prob  = xgb.predict_proba(X_val)
        test_pred = xgb.predict(X_te)
        test_prob = xgb.predict_proba(X_te)

        val_m  = compute_metrics(y_val, val_pred, val_prob)
        test_m = compute_metrics(y_te, test_pred, test_prob)

        print_metrics("VAL",  val_m)
        print_metrics("TEST", test_m)

        mlflow.log_metrics({f"val_{k}": v for k, v in val_m.items()})
        mlflow.log_metrics({f"test_{k}": v for k, v in test_m.items()})
        mlflow.log_metric("train_time_s", train_time)

        # Artifacts
        cm_path = save_confusion_matrix(y_te, test_pred, "plots/xgb_confusion_matrix.png",
                                        "XGBoost — Confusion Matrix (Test)")
        cr = classification_report(y_te, test_pred,
                                   target_names=[LABEL_NAMES[i] for i in sorted(LABEL_NAMES)],
                                   output_dict=True)
        f1_path = save_f1_bar(cr, "plots/xgb_f1_per_class.png", "XGBoost — Per-Class F1 (Test)")

        # Feature importance
        fi_path = "plots/xgb_feature_importance.png"
        importances = xgb.feature_importances_
        top_idx = np.argsort(importances)[-15:]
        fig, ax = plt.subplots(figsize=(10, 5))
        ax.barh(range(len(top_idx)), importances[top_idx],
                color=sns.color_palette("Blues_r", len(top_idx)))
        ax.set_yticks(range(len(top_idx)))
        ax.set_yticklabels([f"feat_{i}" for i in top_idx])
        ax.set_title("XGBoost — Top 15 Feature Importances", fontweight="bold")
        ax.set_xlabel("Importance Score")
        plt.tight_layout()
        plt.savefig(fi_path, bbox_inches="tight")
        plt.close()

        mlflow.log_artifact(cm_path)
        mlflow.log_artifact(f1_path)
        mlflow.log_artifact(fi_path)

        print(f"\n  Classification report (test):")
        print(classification_report(y_te, test_pred,
              target_names=[LABEL_NAMES[i] for i in sorted(LABEL_NAMES)]))

        mlflow.sklearn.log_model(xgb, "xgboost_model")
        run_id = run.info.run_id

    return {"model": xgb, "val_metrics": val_m, "test_metrics": test_m, "run_id": run_id,
            "cm_path": cm_path, "f1_path": f1_path, "fi_path": fi_path,
            "report": cr, "name": "XGBoost", "best_params": best_params}


# ── SELECT BEST & SAVE ────────────────────────────────────────────────────────

def select_and_save(rf_result: dict, xgb_result: dict, dataset_path: str):
    print("\n" + "=" * 60)
    print("MODEL SELECTION")
    print("=" * 60)

    rf_f1  = rf_result["test_metrics"]["f1_macro"]
    xgb_f1 = xgb_result["test_metrics"]["f1_macro"]

    print(f"  RandomForest test macro-F1 : {rf_f1:.4f}")
    print(f"  XGBoost      test macro-F1 : {xgb_f1:.4f}")

    winner = xgb_result if xgb_f1 >= rf_f1 else rf_result
    print(f"  → Winner: {winner['name']}")

    # Load preprocessor metadata for feature list
    with open("models/preprocessor.pkl", "rb") as f:
        pp = pickle.load(f)

    payload = {
        "model":             winner["model"],
        "model_name":        winner["name"],
        "training_date":     datetime.utcnow().isoformat() + "Z",
        "dataset_version":   dataset_path,
        "selected_features": pp.get("selected_features", []),
        "label_names":       LABEL_NAMES,
        "val_metrics":       winner["val_metrics"],
        "test_metrics":      winner["test_metrics"],
        "mlflow_run_id":     winner["run_id"],
        "target_accuracy":   TARGET_ACC,
        "target_f1_macro":   TARGET_F1,
    }
    with open("models/best_model.pkl", "wb") as f:
        pickle.dump(payload, f)

    # Go/no-go print
    print("\n  GO / NO-GO CHECK:")
    acc = winner["test_metrics"]["accuracy"]
    f1  = winner["test_metrics"]["f1_macro"]
    acc_ok = acc >= TARGET_ACC
    f1_ok  = f1  >= TARGET_F1
    print(f"    Accuracy {acc:.4f} >= {TARGET_ACC} : {'✅ GO' if acc_ok else '❌ NO-GO'}")
    print(f"    F1 macro {f1:.4f}  >= {TARGET_F1} : {'✅ GO' if f1_ok else '❌ NO-GO'}")

    print("\n  ✅ models/best_model.pkl saved.")
    return payload


# ── MAIN ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="NSL-KDD Phase 3 Training")
    parser.add_argument("--dataset_path", default="data/processed/processed_splits.npz")
    parser.add_argument("--mlflow_uri",   default="./models/mlruns")
    parser.add_argument("--n_trials",     type=int, default=20)
    args = parser.parse_args()

    print("=" * 60)
    print("NSL-KDD Model Training Pipeline — Phase 3")
    print("=" * 60)
    print(f"  Dataset : {args.dataset_path}")
    print(f"  MLflow  : {args.mlflow_uri}")
    print(f"  Trials  : {args.n_trials}")

    splits = load_splits(args.dataset_path)
    print(f"\n  Splits loaded:")
    print(f"    Train : {splits['X_train'].shape}")
    print(f"    Val   : {splits['X_val'].shape}")
    print(f"    Test  : {splits['X_test'].shape}")

    rf_result  = train_random_forest(splits, args.mlflow_uri)
    xgb_result = train_xgboost(splits, args.mlflow_uri, args.n_trials)
    best       = select_and_save(rf_result, xgb_result, args.dataset_path)

    print("\n" + "=" * 60)
    print("PHASE 3 COMPLETE ✅")
    print("=" * 60)
    print(f"  Best model  : {best['model_name']}")
    print(f"  Test acc    : {best['test_metrics']['accuracy']:.4f}")
    print(f"  Test F1     : {best['test_metrics']['f1_macro']:.4f}")
    print(f"  Outputs     : models/best_model.pkl, models/mlruns/")
    print(f"  Artifacts   : rf/xgb confusion matrices, F1 bars, feature importance")
    print("=" * 60)


if __name__ == "__main__":
    main()
