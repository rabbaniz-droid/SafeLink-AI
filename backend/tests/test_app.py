import os, tempfile
os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "t.db"); os.environ["MODEL_PATH"] = "/nonexistent.joblib"
import pytest
from fastapi.testclient import TestClient
from app.features import extract_features, normalize_url, split_host
from app.scoring import decide
from app.main import app

def test_normalize_adds_scheme_and_lowercases():
    assert normalize_url("Example.COM/a#frag") == "https://example.com/a"

@pytest.mark.parametrize("bad", ["", "   ", "javascript:alert(1)", "ftp://x.com", "http://", "ht tp://x.com", "http://exa mple.com", "a"*3000, "http://[::1"])
def test_normalize_rejects(bad):
    with pytest.raises(ValueError): normalize_url(bad)

def test_ip_and_at_and_port():
    f = extract_features(normalize_url("http://192.168.1.5:8080/login@x"))
    assert f["has_ip"] == 1 and f["has_at"] == 1 and f["unusual_port"] == 1 and f["is_https"] == 0

def test_punycode_idn():
    u = normalize_url("https://аррӏе.com/")
    assert "xn--" in u and extract_features(u)["has_punycode"] == 1

def test_shortener_and_subdomains():
    assert extract_features(normalize_url("https://bit.ly/abc"))["is_shortener"] == 1
    assert extract_features(normalize_url("https://a.b.c.d.example.co.uk/"))["num_subdomains"] == 4
    assert split_host("www.example.co.uk")[1] == "example.co.uk"

def test_https_alone_never_safe_without_model():
    f = extract_features(normalize_url("https://example.com/"))
    d = decide("https://example.com/", "example.com", f, None, {}, [])
    assert d["label"] == "UNKNOWN"

def test_intel_listing_forces_malicious():
    f = extract_features("https://example.com/")
    d = decide("https://example.com/", "example.com", f, 0.01, {"calibrated": True}, [{"source": "X", "status": "listed", "detail": "bad"}])
    assert d["label"] == "MALICIOUS" and d["confidence"] is None

def test_low_score_clean_is_safe_only_with_model():
    f = extract_features("https://example.com/")
    assert decide("u", "h", f, 0.05, {"calibrated": True}, [])["label"] == "SAFE"

def test_risky_url_is_flagged_without_model():
    u = normalize_url("http://secure-login-verify.xyz.example-bank.top:8080/update/account.exe")
    f = extract_features(u)
    assert decide(u, "h", f, None, {}, [])["label"] in ("SUSPICIOUS", "MALICIOUS")

def test_api_flow():
    c = TestClient(app)
    assert c.get("/api/health").json()["status"] == "ok"
    r = c.post("/api/scan", json={"url": "http://192.0.2.1/login"}); assert r.status_code == 200
    body = r.json(); assert body["label"] in ("SUSPICIOUS", "UNKNOWN", "MALICIOUS") and body["id"]
    assert c.get(f"/api/history/{body['id']}").json()["url"] == body["url"]
    assert len(c.get("/api/history").json()) >= 1 and c.get("/api/analytics").json()["total"] >= 1
    assert c.post("/api/scan", json={"url": "javascript:alert(1)"}).status_code == 422
    assert c.post("/api/scan", json={}).status_code == 422
