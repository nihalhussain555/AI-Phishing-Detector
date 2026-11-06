"""Train (and benchmark) the XGBoost URL classifier.

Feature parity is the whole point of this project's ML layer:
utils/feature_extractor.extract_features is called here to build X and is
called again at inference time by services/phishing_ml.py. If the two ever
disagree the model's scores become meaningless, so the loaded model's
expected feature count is checked on every startup.

Run:  python model/train_model.py
"""

import json
import os
import sys

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, f1_score, precision_score,
                             recall_score)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from xgboost import XGBClassifier

BASE_DIR = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(BASE_DIR, ".."))
from utils.feature_extractor import FEATURE_NAMES, extract_features  # noqa: E402

DATASET_PATH = os.path.join(BASE_DIR, "dataset.csv")
AUGMENT_PATH = os.path.join(BASE_DIR, "augment_legit.csv")
MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.pkl")
METRICS_PATH = os.path.join(BASE_DIR, "model_metrics.json")

# Number of features the currently deployed model was trained with. Used to
# benchmark the new feature set on an identical train/test split, so the
# comparison measures the features rather than a different sample of data.
LEGACY_FEATURE_COUNT = 36

XGB_PARAMS = dict(
    n_estimators=400,
    max_depth=6,
    learning_rate=0.08,
    subsample=0.85,
    colsample_bytree=0.85,
    reg_lambda=1.0,
    random_state=42,
    eval_metric="logloss",
)


def load_matrix():
    data = pd.read_csv(DATASET_PATH)
    url_column = data.columns[0]
    label_column = data.columns[-1]
    raw_urls = data[url_column].astype(str)
    # LabelEncoder sorts alphabetically: legitimate=0, phishing=1.
    y = LabelEncoder().fit_transform(data[label_column])
    print(f"Dataset: {data.shape[0]} rows | labels: "
          f"{dict(zip(*np.unique(y, return_counts=True)))}")
    print(f"Extracting {len(FEATURE_NAMES)} lexical features per URL...")
    X = np.array([extract_features(u) for u in raw_urls], dtype=float)
    return X, y, raw_urls


def scores(y_true, y_pred, prob=None):
    return {
        "accuracy": round(accuracy_score(y_true, y_pred) * 100, 2),
        "precision": round(precision_score(y_true, y_pred, zero_division=0) * 100, 2),
        "recall": round(recall_score(y_true, y_pred, zero_division=0) * 100, 2),
        "f1": round(f1_score(y_true, y_pred, zero_division=0) * 100, 2),
    }


def benchmark_targeted(model):
    """Score hand-picked cases the generic split barely contains.

    The public dataset is dominated by long parameterised URLs, so accuracy
    alone says little about whether typosquats are caught or whether real
    sign-in pages are left alone. These two lists state that directly.
    """
    legit = [
        "https://www.paypal.com/myaccount", "https://www.microsoft.com/en-US/",
        "https://www.amazon.com/dp/B08", "https://accounts.google.com/signin",
        "https://www.apple.com/shop", "https://onlinebanking.chase.com/home",
        "https://www.wellsfargo.com/signin/", "https://console.aws.amazon.com/iam/home",
    ]
    lookalike = [
        "http://paypal-secure-login.xyz/a", "http://paypa1.com/verify",
        "http://micr0soft-secure.top/login", "http://secure-apple-id.com/a",
        "http://appleid.com.verify-account.tk/x", "http://arnazon.com/dp/1",
        "http://netflx-login.click/y", "http://chase-verify-account.gq/z",
    ]

    def rate(urls_):
        feats = np.array([extract_features(u) for u in urls_], dtype=float)
        return round(float(model.predict(feats).mean()) * 100, 1)

    return {"legit_flagged_phishing_pct": rate(legit),
            "lookalike_caught_pct": rate(lookalike)}


def load_augmented_train(X_tr, y_tr):
    """Add curated legitimate login/banking URLs to the training split only.

    The public dataset is dominated by parameterised phishing URLs and
    almost never contains a genuine sign-in page, so the model learns that
    "login"/"signin"/"account" in a path means phishing. That produced
    false positives on real banking and cloud consoles.

    Appended to train only: the held-out test set stays byte-identical to
    the baseline's, so the reported delta measures the change rather than a
    different sample. Entries here are real, well-known destinations.
    """
    if not os.path.exists(AUGMENT_PATH):
        return X_tr, y_tr, 0
    aug = pd.read_csv(AUGMENT_PATH)
    urls = aug["url"].astype(str).tolist()
    labels = aug["status"].astype(str).tolist()
    bad = [s for s in set(labels) if s not in ("legitimate", "phishing")]
    if bad:
        raise SystemExit(f"augment_legit.csv has unexpected labels: {bad}")
    X_aug = np.array([extract_features(u) for u in urls], dtype=float)
    y_aug = np.array([0 if s == "legitimate" else 1 for s in labels])
    print(f"Augmented training split with {len(urls)} curated legitimate URL(s).")
    return np.vstack([X_tr, X_aug]), np.concatenate([y_tr, y_aug]), len(urls)


def main():
    X, y, _ = load_matrix()
    if X.shape[1] != len(FEATURE_NAMES):
        raise SystemExit("Feature count mismatch - extract_features is out of sync.")

    idx = np.arange(len(y))
    X_tr, X_te, y_tr, y_te, i_tr, i_te = train_test_split(
        X, y, idx, test_size=0.2, random_state=42, stratify=y)

    print(f"\nTrain {len(y_tr)} | Test {len(y_te)}")

    # ---- Baseline: the deployed model, same split, its own feature width ----
    baseline = None
    baseline_metrics = None
    if os.path.exists(MODEL_PATH):
        try:
            old = joblib.load(MODEL_PATH)
            n_old = getattr(old, "n_features_in_", LEGACY_FEATURE_COUNT)
            if n_old <= X_te.shape[1]:
                preds = old.predict(X_te[:, :n_old])
                baseline_metrics = scores(y_te, preds)
                baseline = old
                print(f"\n=== BASELINE (deployed model, {n_old} features) ===")
                for k, v in baseline_metrics.items():
                    print(f"  {k:10} {v}%")
            else:
                print("Baseline model has more features than current extractor; skipped.")
        except Exception as e:
            print(f"Baseline evaluation skipped: {e}")

    # ---- New model ----
    X_fit, y_fit, n_aug = load_augmented_train(X_tr, y_tr)
    model = XGBClassifier(**XGB_PARAMS)
    print(f"Training with {X_fit.shape[1]} features on {len(y_fit)} rows...")
    model.fit(X_fit, y_fit)

    y_pred = model.predict(X_te)
    new_metrics = scores(y_te, y_pred)
    print("\n=== NEW MODEL ===")
    for k, v in new_metrics.items():
        print(f"  {k:10} {v}%")
    print("\nClassification report:")
    print(classification_report(y_te, y_pred, target_names=["legitimate", "phishing"]))
    print("Confusion matrix [legit, phishing] (rows=actual, cols=predicted):")
    print(confusion_matrix(y_te, y_pred))

    if baseline_metrics:
        print("\n=== DELTA vs baseline (percentage points) ===")
        for k in new_metrics:
            d = new_metrics[k] - baseline_metrics[k]
            print(f"  {k:10} {d:+.2f}")

    print("\nTop 18 most important features:")
    for name, imp in sorted(zip(FEATURE_NAMES, model.feature_importances_),
                           key=lambda x: -x[1])[:18]:
        print(f"  {name:34} {imp:.4f}")

    print("\nTargeted lookalike benchmark (new model):")
    print(f"  {benchmark_targeted(model)}")
    if baseline is not None:
        # The old model can only see the first LEGACY_FEATURE_COUNT columns.
        class _Trim:
            def __init__(self, m): self.m = m
            def predict(self, f): return self.m.predict(f[:, :LEGACY_FEATURE_COUNT])
        print(f"  {benchmark_targeted(_Trim(baseline))} (baseline)")

    joblib.dump(model, MODEL_PATH)
    print(f"\nModel saved -> {MODEL_PATH}")

    payload = {
        "features": len(FEATURE_NAMES),
        "train_size": int(len(y_fit)),
        "test_size": int(len(y_te)),
        "augmented_legit_urls": int(n_aug),
        "new_model": new_metrics,
        "baseline_model": baseline_metrics,
        "targeted_new": benchmark_targeted(model),
        "params": {k: v for k, v in XGB_PARAMS.items()},
    }
    with open(METRICS_PATH, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"Metrics saved -> {METRICS_PATH}")


if __name__ == "__main__":
    main()
