"""Download public feeds and build data/processed/urls.csv (url,label,source,timestamp).

Sources (check each licence/ToS before use or redistribution):
  - URLhaus  (abuse.ch, CC0)            malicious URLs, label=1
  - PhishTank (verified phishing feed)  phishing URLs, label=1; needs a free app key for bulk download
  - Tranco   (research ranking)         benign domains, label=0

KNOWN LIMITATION: Tranco gives domains, not full URLs, so benign rows are homepages while
phishing rows often have long paths. A model can learn "has a path => bad". Use --host-only to
train on scheme+host only, or add real benign deep links (e.g. Common Crawl samples) yourself.
"""
import argparse, csv, io, os, sys, zipfile
from datetime import datetime
from pathlib import Path
import pandas as pd, requests

RAW = Path(__file__).resolve().parent.parent / "data" / "raw"
OUT = Path(__file__).resolve().parent.parent / "data" / "processed" / "urls.csv"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.features import normalize_url

 
def get(url, **kw):
    headers = {
        "User-Agent": "safelink-ai-research/1.0"
    }

    extra_headers = kw.pop("headers", {})
    headers.update(extra_headers)

    r = requests.get(
        url,
        timeout=120,
        headers=headers,
        **kw
    )

    r.raise_for_status()
    return r
 
def urlhaus(n):
    key = os.getenv("URLHAUS_AUTH_KEY", "")

    if not key:
        raise RuntimeError(
            "URLHAUS_AUTH_KEY is missing. Set your URLhaus API key first."
        )

    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"

    r = get(url)

    rows = [
        line for line in r.text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]

    columns = [
        "id", "dateadded", "url", "url_status",
        "last_online", "threat", "tags", "urlhaus_link"
    ]

    df = pd.read_csv(
        io.StringIO("\n".join(rows)),
        header=None,
        names=columns,
        on_bad_lines="skip"
    )

    df = df[["url", "dateadded"]].dropna()
    df = df.rename(columns={"dateadded": "timestamp"})
    df["label"] = 1
    df["source"] = "urlhaus"

    return df.head(n)

def phishtank(n):
    key = os.getenv("PHISHTANK_APP_KEY", "")
    url = f"http://data.phishtank.com/data/{key + '/' if key else ''}online-valid.csv"
    try: r = get(url)
    except Exception as e:
        print(f"PhishTank download failed ({e}); skipping."); return pd.DataFrame(columns=["url", "timestamp", "label", "source"])
    (RAW / "phishtank.csv").write_bytes(r.content)
    df = pd.read_csv(io.BytesIO(r.content)).rename(columns={"submission_time": "timestamp"})[["url", "timestamp"]]
    df["label"], df["source"] = 1, "phishtank"; return df.head(n)

def tranco(n):
    z = zipfile.ZipFile(io.BytesIO(get("https://tranco-list.eu/top-1m.csv.zip").content))
    df = pd.read_csv(z.open("top-1m.csv"), header=None, names=["rank", "domain"]).head(n)
    df["url"] = "https://" + df["domain"]; df["timestamp"] = datetime.utcnow().isoformat()
    df["label"], df["source"] = 0, "tranco"; return df[["url", "timestamp", "label", "source"]]

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--n-per-class", type=int, default=50000); ap.add_argument("--host-only", action="store_true")
    a = ap.parse_args(); RAW.mkdir(parents=True, exist_ok=True); OUT.parent.mkdir(parents=True, exist_ok=True)
    bad = pd.concat([urlhaus(a.n_per_class), phishtank(a.n_per_class)]); good = tranco(a.n_per_class)
    df = pd.concat([bad, good], ignore_index=True)
    def norm(u):
        try: return normalize_url(u)
        except ValueError: return None
    df["url"] = df["url"].map(norm); df = df.dropna(subset=["url"])
    if a.host_only:
        from urllib.parse import urlsplit
        df["url"] = df["url"].map(lambda u: f"{urlsplit(u).scheme}://{urlsplit(u).netloc}/")
    df = df.sort_values("label", ascending=False).drop_duplicates("url")   # conflicting labels -> keep malicious
    df.to_csv(OUT, index=False)
    print(df.groupby(["source", "label"]).size()); print("wrote", OUT, len(df))

if __name__ == "__main__": main()
