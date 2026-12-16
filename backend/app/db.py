import json, sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from .config import DB_PATH

@contextmanager
def conn():
    c = sqlite3.connect(DB_PATH); c.row_factory = sqlite3.Row
    try:
        yield c; c.commit()
    finally:
        c.close()

def init_db():
    with conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, url TEXT NOT NULL, host TEXT,
            label TEXT NOT NULL, ml_score REAL, heuristic_score REAL, result_json TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at)")

def save_scan(result: dict) -> int:
    with conn() as c:
        cur = c.execute("INSERT INTO scans(created_at,url,host,label,ml_score,heuristic_score,result_json) VALUES(?,?,?,?,?,?,?)",
            (result["scanned_at"], result["url"], result["host"], result["label"], result["ml"].get("score"),
             result["heuristic_score"], json.dumps(result)))
        return cur.lastrowid

def _row(r):
    d = json.loads(r["result_json"]); d["id"] = r["id"]; return d

def history(limit=50, offset=0):
    with conn() as c:
        return [_row(r) for r in c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))]

def get_scan(i: int):
    with conn() as c:
        r = c.execute("SELECT * FROM scans WHERE id=?", (i,)).fetchone()
        return _row(r) if r else None

def analytics():
    with conn() as c:
        by_label = {r["label"]: r["n"] for r in c.execute("SELECT label, COUNT(*) n FROM scans GROUP BY label")}
        per_day = [dict(r) for r in c.execute("SELECT substr(created_at,1,10) day, label, COUNT(*) n FROM scans GROUP BY day,label ORDER BY day DESC LIMIT 60")]
        flags: dict[str, int] = {}
        for r in c.execute("SELECT result_json FROM scans WHERE label IN ('SUSPICIOUS','MALICIOUS') ORDER BY id DESC LIMIT 500"):
            for x in json.loads(r["result_json"]).get("reasons", []): flags[x["text"]] = flags.get(x["text"], 0) + 1
        top = sorted(({"reason": k, "count": v} for k, v in flags.items()), key=lambda x: -x["count"])[:8]
        total = sum(by_label.values())
    return {"total": total, "by_label": by_label, "per_day": per_day, "top_reasons": top}
