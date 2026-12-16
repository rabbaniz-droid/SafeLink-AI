
"""SafeLink experimental training using the URL-Phish dataset.

Does not overwrite the production model or existing training reports.
"""
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd

from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    brier_score_loss,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.features import FEATURE_NAMES, extract_features, split_host

DATA_PATH = ROOT / "data" / "processed" / "url_phish_experiment.csv"
OUTPUT_DIR = ROOT / "models" / "url_phish_experiment"
SEED = 42


def main():
    if not DATA_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATA_PATH}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading experimental dataset...")
    df = pd.read_csv(DATA_PATH)

    df = df.dropna(subset=["url", "label"]).copy()
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df.dropna(subset=["label"])
    df = df[df["label"].isin([0, 1])].copy()
    df["label"] = df["label"].astype(int)
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    print("Extracting SafeLink's 25 URL features...")
    valid_rows = []
    feature_rows = []

    for i, url in enumerate(df["url"].astype(str)):
        try:
            normalized = url.strip()
            parts = urlsplit(normalized)
            host = (parts.hostname or "").lower()

            if parts.scheme.lower() not in ("http", "https") or not host:
                continue

            domain = split_host(host)[1]
            if not domain:
                continue

            features = extract_features(normalized)
            valid_rows.append((normalized, int(df.loc[i, "label"]), domain))
            feature_rows.append(features)

        except (ValueError, TypeError):
            continue

        if (i + 1) % 20000 == 0:
            print(f"Processed {i + 1}/{len(df)} URLs")

    clean = pd.DataFrame(valid_rows, columns=["url", "label", "domain"])
    X = pd.DataFrame(feature_rows)[FEATURE_NAMES]
    y = clean["label"].to_numpy()
    groups = clean["domain"].to_numpy()

    if len(clean) == 0 or len(np.unique(y)) != 2:
        raise ValueError("Dataset must contain valid URLs from both classes.")

    print("\nDataset summary")
    print("Valid URLs:", len(clean))
    print("Safe:", int((y == 0).sum()))
    print("Phishing:", int((y == 1).sum()))
    print("Registered domains:", clean["domain"].nunique())

    # Split whole registered domains, not individual URLs.
    splitter = GroupShuffleSplit(
        n_splits=1, test_size=0.20, random_state=SEED
    )
    train_idx, test_idx = next(splitter.split(X, y, groups))

    train_domains = set(groups[train_idx])
    test_domains = set(groups[test_idx])

    assert not train_domains.intersection(test_domains), "Domain leakage detected!"

    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    if len(np.unique(y_train)) != 2 or len(np.unique(y_test)) != 2:
        raise ValueError("Train and test splits must each contain both labels.")

    print("\nTrain URLs:", len(train_idx))
    print("Test URLs:", len(test_idx))
    print("Train domains:", len(train_domains))
    print("Test domains:", len(test_domains))
    print("Domain overlap: 0")

    models = {
        "Decision Tree": DecisionTreeClassifier(
            max_depth=12,
            class_weight="balanced",
            random_state=SEED,
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=300,
            n_jobs=-1,
            class_weight="balanced",
            random_state=SEED,
        ),
        "Logistic Regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(
                max_iter=2000,
                class_weight="balanced",
                random_state=SEED,
            ),
        ),
    }

    results = []
    fitted = {}

    for name, estimator in models.items():
        print(f"\nTraining {name}...")

        calibrated = CalibratedClassifierCV(
            estimator, cv=3, method="sigmoid"
        )
        calibrated.fit(X_train, y_train)

        probabilities = calibrated.predict_proba(X_test)[:, 1]
        predictions = (probabilities >= 0.5).astype(int)

        tn, fp, fn, tp = confusion_matrix(
            y_test, predictions, labels=[0, 1]
        ).ravel()

        row = {
            "model": name,
            "accuracy": accuracy_score(y_test, predictions),
            "precision": precision_score(
                y_test, predictions, zero_division=0
            ),
            "recall": recall_score(
                y_test, predictions, zero_division=0
            ),
            "f1": f1_score(y_test, predictions, zero_division=0),
            "roc_auc": roc_auc_score(y_test, probabilities),
            "fpr": fp / max(fp + tn, 1),
            "brier": brier_score_loss(y_test, probabilities),
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        }

        results.append(row)
        fitted[name] = (calibrated, probabilities)
        print(pd.Series(row).to_string())

    comparison = pd.DataFrame(results).round(4)
    comparison.to_csv(OUTPUT_DIR / "model_comparison.csv", index=False)

    eligible = comparison[comparison["fpr"] <= 0.02]
    if len(eligible):
        best_name = eligible.sort_values(
            "recall", ascending=False
        ).iloc[0]["model"]
    else:
        best_name = comparison.sort_values(
            "f1", ascending=False
        ).iloc[0]["model"]

    print("\nExperimental model comparison:")
    print(comparison.to_string(index=False))
    print("\nSelected experimental model:", best_name)

    # Train selected model on training data only.
    final_model = fitted[best_name][0]

    meta = {
        "name": best_name,
        "dataset": "URL-Phish experimental dataset",
        "calibrated": True,
        "split": "group split by registered domain",
        "n_rows": int(len(clean)),
        "train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "train_domains": int(len(train_domains)),
        "test_domains": int(len(test_domains)),
        "metrics": comparison[
            comparison["model"] == best_name
        ].iloc[0].to_dict(),
        "note": (
            "Offline experimental holdout metrics; "
            "not a guarantee of live phishing detection."
        ),
    }

    joblib.dump(
        {
            "model": final_model,
            "feature_names": FEATURE_NAMES,
            "meta": meta,
        },
        OUTPUT_DIR / "experimental_model.joblib",
    )

    (OUTPUT_DIR / "metrics.json").write_text(
        json.dumps(meta, indent=2, default=float),
        encoding="utf-8",
    )

    print("\nEXPERIMENT COMPLETED")
    print("Results folder:", OUTPUT_DIR)
    print("Production model was NOT changed.")


if __name__ == "__main__":
    main()
