"""Train and compare 5 classifiers on data/processed/urls.csv and save the best one.

Leakage controls: exact-duplicate removal, and a GROUP split by registered domain so the same
domain never appears in both train and test. If a 'timestamp' column parses, --time-split uses the
newest 20% (by date) as test instead. Selection: highest phishing recall among models with
false-positive rate <= 2% at threshold 0.5 (fallback: best F1).
"""
import argparse, json, sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, seaborn as sns
from sklearn.calibration import CalibratedClassifierCV, calibration_curve
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score, brier_score_loss)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
ROOT = Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from app.features import FEATURE_NAMES, extract_features, split_host
from urllib.parse import urlsplit

def models(seed):
    m = {"Random Forest": RandomForestClassifier(300, n_jobs=-1, class_weight="balanced", random_state=seed),
         "Decision Tree": DecisionTreeClassifier(max_depth=12, class_weight="balanced", random_state=seed),
         "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
         "SVM (RBF)": make_pipeline(StandardScaler(), SVC(probability=True, class_weight="balanced", random_state=seed))}
    try:
        from xgboost import XGBClassifier
        m["XGBoost"] = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=.1, eval_metric="logloss", random_state=seed)
    except ImportError: print("xgboost not installed; skipping")
    return m

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--data", default=ROOT / "data/processed/urls.csv")
    ap.add_argument("--time-split", action="store_true"); ap.add_argument("--max-svm-rows", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=42); a = ap.parse_args()
    df = pd.read_csv(a.data).drop_duplicates("url").reset_index(drop=True)
    df["domain"] = df["url"].map(lambda u: split_host((urlsplit(u).hostname or ""))[1])
    X = pd.DataFrame([extract_features(u) for u in df["url"]])[FEATURE_NAMES]; y = df["label"].values
    if a.time_split and "timestamp" in df and pd.to_datetime(df["timestamp"], errors="coerce").notna().mean() > .9:
        t = pd.to_datetime(df["timestamp"], errors="coerce", utc=True); cut = t.quantile(.8)
        tr, te = np.where(t <= cut)[0], np.where(t > cut)[0]; split = "time-aware (newest 20% as test)"
    else:
        tr, te = next(GroupShuffleSplit(1, test_size=.2, random_state=a.seed).split(X, y, df["domain"])); split = "group split by registered domain"
    assert not set(df.loc[tr, "domain"]) & set(df.loc[te, "domain"]) or "time" in split, "domain leakage"
    print(f"{len(df)} rows, {y.mean():.1%} malicious, split: {split}")
    out = ROOT / "models"; out.mkdir(exist_ok=True); rows, fitted = [], {}
    for name, est in models(a.seed).items():
        Xtr, ytr = X.iloc[tr], y[tr]
        if name.startswith("SVM") and len(tr) > a.max_svm_rows:
            idx = np.random.RandomState(a.seed).choice(len(tr), a.max_svm_rows, replace=False); Xtr, ytr = Xtr.iloc[idx], ytr[idx]
        cal = CalibratedClassifierCV(est, cv=3, method="sigmoid").fit(Xtr, ytr)
        p = cal.predict_proba(X.iloc[te])[:, 1]; pred = (p >= .5).astype(int); tn, fp, fn, tp = confusion_matrix(y[te], pred).ravel()
        rows.append({"model": name, "accuracy": accuracy_score(y[te], pred), "precision": precision_score(y[te], pred, zero_division=0),
            "recall": recall_score(y[te], pred), "f1": f1_score(y[te], pred), "roc_auc": roc_auc_score(y[te], p),
            "fpr": fp / max(fp + tn, 1), "brier": brier_score_loss(y[te], p), "tn": tn, "fp": fp, "fn": fn, "tp": tp})
        fitted[name] = (cal, p); print(rows[-1])
    res = pd.DataFrame(rows).round(4); ok = res[res.fpr <= .02]
    best = (ok.sort_values("recall", ascending=False) if len(ok) else res.sort_values("f1", ascending=False)).iloc[0]["model"]
    res.to_csv(out / "model_comparison.csv", index=False)
    # plots
    cm = confusion_matrix(y[te], (fitted[best][1] >= .5).astype(int))
    plt.figure(figsize=(4, 3.5)); sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=["safe", "malicious"], yticklabels=["safe", "malicious"])
    plt.title(f"{best}: confusion matrix"); plt.tight_layout(); plt.savefig(out / "confusion_matrix.png", dpi=140); plt.close()
    from sklearn.metrics import roc_curve
    plt.figure(figsize=(5, 4))
    for n, (_, p) in fitted.items():
        fpr, tpr, _ = roc_curve(y[te], p); plt.plot(fpr, tpr, label=n)
    plt.plot([0, 1], [0, 1], "k--"); plt.xlabel("False positive rate"); plt.ylabel("True positive rate"); plt.legend(); plt.tight_layout()
    plt.savefig(out / "roc.png", dpi=140); plt.close()
    pt, pp = calibration_curve(y[te], fitted[best][1], n_bins=10); plt.figure(figsize=(4, 4)); plt.plot(pp, pt, "o-"); plt.plot([0, 1], [0, 1], "k--")
    plt.xlabel("Predicted"); plt.ylabel("Observed"); plt.title("Calibration"); plt.tight_layout(); plt.savefig(out / "calibration.png", dpi=140); plt.close()
    final = CalibratedClassifierCV(models(a.seed)[best], cv=3, method="sigmoid").fit(X.iloc[tr], y[tr])
    meta = {"name": best, "calibrated": True, "split": split, "n_rows": int(len(df)), "metrics": res[res.model == best].iloc[0].to_dict(),
            "note": "Metrics are from an offline hold-out set, not live traffic."}
    joblib.dump({"model": final, "feature_names": FEATURE_NAMES, "meta": meta}, out / "best_model.joblib")
    (out / "metrics.json").write_text(json.dumps(meta, indent=2, default=float)); print("best:", best)

if __name__ == "__main__": main()
