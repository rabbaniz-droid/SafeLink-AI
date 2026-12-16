
"""Choose a Random Forest threshold using validation data only."""

import sys
import json
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.features import FEATURE_NAMES, extract_features, split_host

DATA = ROOT / "data/processed/url_phish_experiment.csv"
MODEL_PATH = ROOT / "models/url_phish_experiment/experimental_model.joblib"
OUT = ROOT / "models/url_phish_experiment/threshold_analysis.json"

SEED = 42


def main():
    print("Loading dataset and existing experimental model...")
    df = pd.read_csv(DATA).drop_duplicates("url").reset_index(drop=True)

    rows, features = [], []

    print("Extracting features...")
    for url, label in zip(df.url.astype(str), df.label):
        try:
            p = urlsplit(url)
            host = (p.hostname or "").lower()

            if p.scheme.lower() not in ("http", "https") or not host:
                continue

            domain = split_host(host)[1]
            if not domain:
                continue

            rows.append((int(label), domain))
            features.append(extract_features(url))
        except (ValueError, TypeError):
            continue

    data = pd.DataFrame(rows, columns=["label", "domain"])
    X = pd.DataFrame(features)[FEATURE_NAMES]
    y = data.label.to_numpy()
    groups = data.domain.to_numpy()

    # Reproduce the original experiment's untouched test split.
    outer = GroupShuffleSplit(
        n_splits=1, test_size=0.20, random_state=SEED
    )
    train_idx, test_idx = next(outer.split(X, y, groups))

    # Divide original training data into model-fit and validation groups.
    inner = GroupShuffleSplit(
        n_splits=1, test_size=0.20, random_state=SEED + 1
    )
    fit_rel, val_rel = next(
        inner.split(
            X.iloc[train_idx],
            y[train_idx],
            groups[train_idx],
        )
    )

    fit_idx = train_idx[fit_rel]
    val_idx = train_idx[val_rel]

    assert not (
        set(groups[fit_idx]) & set(groups[val_idx])
    ), "Fit/validation domain leakage!"

    assert not (
        set(groups[val_idx]) & set(groups[test_idx])
    ), "Validation/test domain leakage!"

    print("Training validation model...")

    estimator = RandomForestClassifier(
        n_estimators=300,
        n_jobs=-1,
        class_weight="balanced",
        random_state=SEED,
    )

    validation_model = CalibratedClassifierCV(
        estimator, cv=3, method="sigmoid"
    )
    validation_model.fit(X.iloc[fit_idx], y[fit_idx])

    val_prob = validation_model.predict_proba(
        X.iloc[val_idx]
    )[:, 1]

    thresholds = np.arange(0.05, 0.951, 0.01)
    candidates = []

    for threshold in thresholds:
        pred = (val_prob >= threshold).astype(int)
        tn, fp, fn, tp = confusion_matrix(
            y[val_idx], pred, labels=[0, 1]
        ).ravel()

        fpr = fp / max(tn + fp, 1)

        candidates.append({
            "threshold": round(float(threshold), 2),
            "precision": float(precision_score(
                y[val_idx], pred, zero_division=0
            )),
            "recall": float(recall_score(
                y[val_idx], pred, zero_division=0
            )),
            "f1": float(f1_score(
                y[val_idx], pred, zero_division=0
            )),
            "fpr": float(fpr),
        })

    eligible = [r for r in candidates if r["fpr"] <= 0.02]

    if not eligible:
        raise RuntimeError(
            "No validation threshold satisfies the 2% FPR limit."
        )

    chosen = max(
        eligible,
        key=lambda r: (r["recall"], r["precision"])
    )

    print("\nChosen threshold from validation data:")
    print(json.dumps(chosen, indent=2))

    # Evaluate the already-saved model on the untouched test set.
    print("\nEvaluating on untouched test set...")
    bundle = joblib.load(MODEL_PATH)
    production_of_experiment = bundle["model"]

    test_prob = production_of_experiment.predict_proba(
        X.iloc[test_idx]
    )[:, 1]

    pred = (test_prob >= chosen["threshold"]).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y[test_idx], pred, labels=[0, 1]
    ).ravel()

    test_result = {
        "threshold": chosen["threshold"],
        "precision": float(precision_score(
            y[test_idx], pred, zero_division=0
        )),
        "recall": float(recall_score(
            y[test_idx], pred, zero_division=0
        )),
        "f1": float(f1_score(y[test_idx], pred, zero_division=0)),
        "fpr": float(fp / max(tn + fp, 1)),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }

    result = {
        "selection_method": "Validation split; maximum recall with FPR <= 2%",
        "validation_result": chosen,
        "untouched_test_result": test_result,
        "note": "Offline experiment only; not a guarantee of live detection."
    }

    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print("\nFINAL UNTOUCHED TEST RESULTS:")
    print(json.dumps(test_result, indent=2))
    print("\nSaved:", OUT)
    print("Original and experimental model files were not modified.")


if __name__ == "__main__":
    main()
