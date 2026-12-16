import time
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from . import config, db, intel
from .features import extract_features, normalize_url
from .scoring import Model, build_result

app = FastAPI(title="SafeLink AI", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=config.CORS_ORIGINS, allow_methods=["GET", "POST"], allow_headers=["Content-Type"])
db.init_db()
model = Model(config.MODEL_PATH)
_hits: dict[str, deque] = defaultdict(deque)

@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path == "/api/scan" and request.method == "POST":
        ip = request.client.host if request.client else "unknown"
        now, q = time.time(), _hits[ip]
        while q and now - q[0] > 60: q.popleft()
        if len(q) >= config.SCAN_RATE_LIMIT:
            return JSONResponse({"detail": "Too many scans. Wait a minute and try again."}, 429, headers={"Retry-After": "60"})
        q.append(now)
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)

@app.post("/api/scan")
async def scan(req: ScanRequest):
    try:
        url = normalize_url(req.url)
    except ValueError as e:
        raise HTTPException(422, str(e))
    feats = extract_features(url)
    host = urlsplit(url).hostname or ""
    ml_score = model.predict(feats)
    results = await intel.check_all(url)
    result = build_result(url, host, feats, ml_score, model.meta, results)
    result["id"] = db.save_scan(result)
    return result

@app.get("/api/history")
def get_history(limit: int = 50, offset: int = 0):
    return db.history(max(1, min(limit, 200)), max(0, offset))

@app.get("/api/history/{scan_id}")
def get_history_item(scan_id: int):
    r = db.get_scan(scan_id)
    if not r: raise HTTPException(404, "Scan not found.")
    return r

@app.get("/api/analytics")
def get_analytics():
    return db.analytics()

@app.get("/api/health")
def health():
    return {"status": "ok", "model_loaded": model.available, "model": model.meta, "sources": intel.source_status()}

DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if DIST.exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")
    @app.get("/{path:path}")
    def spa(path: str):
        f = (DIST / path).resolve()
        return FileResponse(f if f.is_file() and DIST in f.parents else DIST / "index.html")
