"""Threat-intelligence lookups. Only fixed, allow-listed hosts are contacted; submitted URLs are never fetched."""
from __future__ import annotations
import asyncio, base64, csv
from urllib.parse import urlsplit
import httpx
from . import config

ALLOWED_HOSTS = {"safebrowsing.googleapis.com", "www.virustotal.com", "urlhaus-api.abuse.ch"}
MAX_BYTES = 512 * 1024
TIMEOUT = httpx.Timeout(6.0)

def _result(source, status, **kw):  # status: clean | listed | not_found | unavailable | error
    return {"source": source, "status": status, **kw}

async def _request(method, url, **kw):
    assert urlsplit(url).hostname in ALLOWED_HOSTS, "host not allow-listed"
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as c:
        async with c.stream(method, url, **kw) as r:
            body = b""
            async for chunk in r.aiter_bytes():
                body += chunk
                if len(body) > MAX_BYTES: raise ValueError("response too large")
            r.raise_for_status()
            import json; return json.loads(body or b"{}")

async def google_safe_browsing(url):
    if not config.GSB_API_KEY: return _result("Google Safe Browsing", "unavailable", detail="No API key configured.")
    body = {"client": {"clientId": "safelink-ai", "clientVersion": "1.0"}, "threatInfo": {
        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        d = await _request("POST", "https://safebrowsing.googleapis.com/v4/threatMatches:find",
                           params={"key": config.GSB_API_KEY}, json=body)
        m = d.get("matches", [])
        if m: return _result("Google Safe Browsing", "listed", detail="Matched: " + ", ".join(sorted({x["threatType"] for x in m})))
        return _result("Google Safe Browsing", "not_found", detail="No match. This does not prove the URL is safe.")
    except Exception as e:
        return _result("Google Safe Browsing", "error", detail=f"Lookup failed ({type(e).__name__}).")

async def virustotal(url):
    if not config.VT_API_KEY: return _result("VirusTotal", "unavailable", detail="No API key configured.")
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        d = await _request("GET", f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": config.VT_API_KEY})
        s = d["data"]["attributes"]["last_analysis_stats"]
        bad = s.get("malicious", 0) + s.get("phishing", 0)
        if bad >= 2: return _result("VirusTotal", "listed", detail=f"{bad} engines flagged this URL ({s.get('suspicious',0)} suspicious).")
        return _result("VirusTotal", "not_found" if bad == 0 else "clean", detail=f"{bad} engine(s) flagged it, {s.get('harmless',0)} harmless.")
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404: return _result("VirusTotal", "not_found", detail="URL has not been analysed by VirusTotal.")
        return _result("VirusTotal", "error", detail=f"Lookup failed (HTTP {e.response.status_code}).")
    except Exception as e:
        return _result("VirusTotal", "error", detail=f"Lookup failed ({type(e).__name__}).")

async def urlhaus(url):
    if not config.URLHAUS_AUTH_KEY: return _result("URLhaus", "unavailable", detail="No Auth-Key configured.")
    try:
        d = await _request("POST", "https://urlhaus-api.abuse.ch/v1/url/", headers={"Auth-Key": config.URLHAUS_AUTH_KEY}, data={"url": url})
        if d.get("query_status") == "ok":
            return _result("URLhaus", "listed", detail=f"Listed as {d.get('threat','malware distribution')} (status: {d.get('url_status')}).")
        return _result("URLhaus", "not_found", detail="Not in URLhaus.")
    except Exception as e:
        return _result("URLhaus", "error", detail=f"Lookup failed ({type(e).__name__}).")

_feed_cache: dict = {}
def _load_feed(path, col_candidates):
    key = (str(path), path.stat().st_mtime if path.exists() else 0)
    if key in _feed_cache: return _feed_cache[key]
    s = set()
    if path.exists():
        with open(path, newline="", encoding="utf-8", errors="ignore") as fh:
            lines = (l for l in fh if not l.startswith("#"))
            for row in csv.DictReader(lines):
                for c in col_candidates:
                    if row.get(c): s.add(row[c].strip().rstrip("/").lower()); break
    _feed_cache.clear(); _feed_cache[key] = s
    return s

async def phishtank(url):
    """Offline lookup against a PhishTank feed file you downloaded yourself (see README)."""
    if not config.PHISHTANK_FEED.exists(): return _result("PhishTank (local feed)", "unavailable", detail="Feed file not found.")
    feed = await asyncio.to_thread(_load_feed, config.PHISHTANK_FEED, ["url"])
    hit = url.rstrip("/").lower() in feed
    return _result("PhishTank (local feed)", "listed" if hit else "not_found",
                   detail="Listed in PhishTank feed." if hit else "Not in the downloaded feed (feed may be outdated).")

async def check_all(url):
    return list(await asyncio.gather(google_safe_browsing(url), virustotal(url), urlhaus(url), phishtank(url)))

def source_status():
    return [
        {"name": "Google Safe Browsing", "configured": bool(config.GSB_API_KEY), "mode": "live API", "needs": "GOOGLE_SAFE_BROWSING_API_KEY"},
        {"name": "VirusTotal", "configured": bool(config.VT_API_KEY), "mode": "live API (lookup only, never submits URLs)", "needs": "VIRUSTOTAL_API_KEY"},
        {"name": "URLhaus", "configured": bool(config.URLHAUS_AUTH_KEY), "mode": "live API", "needs": "URLHAUS_AUTH_KEY"},
        {"name": "PhishTank", "configured": config.PHISHTANK_FEED.exists(), "mode": "local feed file", "needs": "data/raw/phishtank.csv"},
    ]
