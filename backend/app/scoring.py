"""Combine ML output, rule-based signals and threat intelligence into one verdict."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import joblib
from .features import FEATURE_NAMES, extract_features, heuristic_reasons
from . import config

class Model:
    def __init__(self, path: Path):
        self.bundle = joblib.load(path) if path.exists() else None
    @property
    def available(self): return self.bundle is not None
    @property
    def meta(self): return self.bundle["meta"] if self.bundle else {}
    def predict(self, feats: dict):
        if not self.bundle: return None
        x = [[feats[n] for n in self.bundle["feature_names"]]]
        return float(self.bundle["model"].predict_proba(x)[0][1])

def decide(url, host, feats, ml_score, ml_meta, intel):
    rules = heuristic_reasons(feats)
    h = min(1.0, sum(r["weight"] for r in rules))
    reasons = [{"text": r["text"], "source": "URL pattern"} for r in rules]
    listed = [i for i in intel if i["status"] == "listed"]
    checked = [i for i in intel if i["status"] in ("listed", "not_found", "clean")]
    unavailable = [i["source"] for i in intel if i["status"] in ("unavailable", "error")]
    calibrated = bool(ml_meta.get("calibrated"))
    for i in listed: reasons.insert(0, {"text": f"{i['source']}: {i['detail']}", "source": "Threat intelligence"})
    if ml_score is not None and ml_score >= config.ML_THRESHOLD:
        reasons.append({"text": f"The ML model scored this URL {ml_score:.0%} likely to be malicious.", "source": "ML model"})

    if listed: label = "MALICIOUS"
    elif ml_score is not None and ml_score >= .85: label = "MALICIOUS"
    elif (ml_score is not None and ml_score >= config.ML_THRESHOLD) or h >= .4: label = "SUSPICIOUS"
    elif ml_score is not None and ml_score < .2 and h < .2: label = "SAFE"
    else: label = "UNKNOWN"
    if ml_score is None and label == "SAFE": label = "UNKNOWN"
    if label == "UNKNOWN" and not reasons:
        reasons.append({"text": "Not enough evidence to call this URL safe or harmful.", "source": "Combined"})
    if label == "SAFE":
        reasons.append({"text": "No suspicious URL patterns and a low model score. HTTPS alone was not used as evidence.", "source": "Combined"})

    confidence = None
    if calibrated and ml_score is not None and not listed:
        confidence = round(max(ml_score, 1 - ml_score), 3)
    actions = {
        "MALICIOUS": ["Do not open this link or enter any information.", "If you already did, change the password for any account you typed in and contact your bank if payment details were entered.", "Report it to the impersonated service or to cybercrime.gov.in."],
        "SUSPICIOUS": ["Do not log in or download files from this link.", "Reach the service by typing its official address yourself.", "Ask the sender through a different channel if the link came in a message."],
        "UNKNOWN": ["Treat the link with caution until you can verify the sender.", "Open the official site by typing its address yourself instead."],
        "SAFE": ["No threat signals were found, but no scanner can guarantee safety.", "Still check the domain name carefully before entering any credentials."],
    }[label]
    return {"label": label, "heuristic_score": round(h, 3), "reasons": reasons, "actions": actions, "confidence": confidence,
            "checks_unavailable": unavailable, "intel_checked": len(checked)}

def build_result(url, host, feats, ml_score, ml_meta, intel):
    d = decide(url, host, feats, ml_score, ml_meta, intel)
    return {"url": url, "host": host, "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ml": {"available": ml_score is not None, "score": None if ml_score is None else round(ml_score, 4),
                   "model": ml_meta.get("name"), "calibrated": bool(ml_meta.get("calibrated"))},
            "intel": intel, "features": feats, **d}
