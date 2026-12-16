# SafeLink AI

AI-assisted URL checker: FastAPI + scikit-learn backend, React/Vite/TypeScript/Tailwind frontend, SQLite history.
It classifies any http(s) URL as **Safe, Suspicious, Phishing/Malicious or Unknown**. It never opens or fetches submitted URLs.

## Status of this package (read first)
- Backend, feature extraction, scoring, DB, rate limiting, threat-intel modules, frontend (6 pages) and tests are complete. `pytest` passes (18 tests), the frontend builds, and a live scan through the API worked.
- **No trained model is included.** The build sandbox could not reach PhishTank, URLhaus or Tranco, and fabricating data would make any accuracy figure meaningless. Run steps 2-3 on your machine to train on real feeds. Until then the app uses URL-pattern rules and threat feeds, and never returns "Safe" without a model (it returns "Unknown"). The training script was smoke-tested only on throwaway data, which was deleted.
- Live threat-intel calls (Google Safe Browsing, VirusTotal, URLhaus) follow their documented APIs but were **not run against the real services**; test once with your keys.

## 1. Setup
```bash
cd backend && python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
cp .env.example .env        # add any keys you have; all are optional
```
## 2. Build the dataset
```bash
python ml/prepare_dataset.py --n-per-class 50000
```
Pulls URLhaus (malicious), PhishTank (free app key recommended: `PHISHTANK_APP_KEY`) and Tranco (benign), normalises, de-duplicates and writes `data/processed/urls.csv`. Check each source's licence before redistributing data.
**Bias warning:** Tranco has homepages only, so benign rows have no paths. Use `--host-only` or add real benign deep links, otherwise the model may learn "has a path = bad".
## 3. Train
```bash
python ml/train.py                # group split by registered domain
python ml/train.py --time-split   # newest 20% by timestamp as test set
```
Compares Random Forest, Decision Tree, Logistic Regression, SVM and XGBoost (probability-calibrated). Picks the highest phishing recall among models with false-positive rate <= 2%. Writes `models/best_model.joblib`, `model_comparison.csv`, `metrics.json`, and confusion-matrix, ROC and calibration plots. Metrics are offline hold-out results, not live accuracy.
## 4. Run
```bash
uvicorn app.main:app --reload --port 8000        # backend
cd ../frontend && npm install && npm run dev      # http://localhost:5173 (proxies /api)
```
## 5. Test
```bash
cd backend && pytest -q
```
Offline tests cover normalisation, malformed/IP/@/punycode/shortened URLs, decision logic and the API. Live feed checks need keys; never open dangerous test URLs in a browser.

## API
`POST /api/scan {url}` · `GET /api/history` · `GET /api/analytics` · `GET /api/health` (plus `GET /api/history/{id}`). Rate limit: 20 scans/min/IP.

## Threat intelligence
| Source | Mode | Config |
|---|---|---|
| Google Safe Browsing v4 | live | `GOOGLE_SAFE_BROWSING_API_KEY` |
| VirusTotal v3 | live, lookup only | `VIRUSTOTAL_API_KEY` |
| URLhaus | live | `URLHAUS_AUTH_KEY` |
| PhishTank | local feed (`data/raw/phishtank.csv`) | none |
Check each provider's terms and rate limits. Missing or failed sources are reported per scan.

## Security design
No URL fetching, rendering or downloads. Outbound calls go only to three allow-listed API hosts, redirects off, 6s timeout, 512 KB cap. Keys stay in backend env vars. Input limited to 2048 chars, http/https only, IDNA-normalised hosts, parameterised SQL, UI renders values as text.

## Deployment
```bash
cd frontend && npm run build          # FastAPI serves frontend/dist automatically
cd ../backend && uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 2
```
Use HTTPS (Caddy/nginx) and set `CORS_ORIGINS`. The rate limiter is per-process; use a proxy limit or Redis for multiple workers.
