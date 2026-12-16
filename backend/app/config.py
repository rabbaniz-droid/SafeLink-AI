import os
from pathlib import Path
try:
    from dotenv import load_dotenv; load_dotenv()
except ImportError:
    pass
BASE = Path(__file__).resolve().parent.parent
MODEL_PATH = Path(os.getenv("MODEL_PATH", BASE / "models" / "best_model.joblib"))
DB_PATH = Path(os.getenv("DB_PATH", BASE / "safelink.db"))
GSB_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "")
PHISHTANK_FEED = Path(os.getenv("PHISHTANK_FEED", BASE / "data" / "raw" / "phishtank.csv"))
URLHAUS_FEED = Path(os.getenv("URLHAUS_FEED", BASE / "data" / "raw" / "urlhaus.csv"))
CORS_ORIGINS = [o for o in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if o]
SCAN_RATE_LIMIT = int(os.getenv("SCAN_RATE_LIMIT_PER_MIN", "20"))
ML_THRESHOLD = float(os.getenv("ML_THRESHOLD", "0.50"))