"""Central configuration for PhishGuard. No absolute paths, no secrets."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
try:  # load secrets from .env if python-dotenv is installed (never commit .env)
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass
DATA_RAW = ROOT / "data" / "raw"
DATA_PROCESSED = ROOT / "data" / "processed"
DEMO_EMAILS_CSV = ROOT / "data" / "demo_emails.csv"
AI_CLASSIFICATIONS_CSV = ROOT / "data" / "ai_classifications.csv"
MODEL_DIR = ROOT / "models" / "saved"
REPORT_DIR = ROOT / "evaluation" / "reports"
FINAL_MODEL_PATH = MODEL_DIR / "phishguard_model.joblib"
# Dataset location can be overridden: PHISHGUARD_DATASET=/path/to/Balanced_Dataset.csv
DATASET_PATH = Path(os.environ.get("PHISHGUARD_DATASET", DATA_RAW / "Balanced_Dataset.csv"))

RANDOM_STATE = 42
MAX_BODY_CHARS = 5000          # bodies are truncated (a few are >1M characters)
MIN_CLEAN_CHARS = 20           # shorter cleaned bodies are treated as invalid
TEST_SIZE = 0.15
VAL_SIZE = 0.15
TFIDF_MAX_FEATURES = 30000
RF_SELECTED_FEATURES = 3000
MIN_RECALL_FOR_SELECTION = 0.90  # model must reach this phishing-class recall on validation

# ---- Rule-based risk scoring (project-specific heuristic points, NOT probabilities) ----
RISK_WEIGHTS = {
    "sender": 20,        # strong sender/domain evidence
    "pressure": 15,      # urgency / threats / account-suspension claims
    "credential": 25,    # request for password / OTP / bank details
    "url": 25,           # suspicious URL
    "attachment": 15,    # risky attachment reference
}
# Reduced points when only weak evidence exists in a category
RISK_PARTIAL = {"sender": 10, "pressure": 8, "url": 12}
RISK_THRESHOLDS = {"medium": 30, "high": 60}   # 0-29 low, 30-59 medium, 60-100 high

# ---- Final decision policy ----
ML_PHISHING_THRESHOLD = 0.50       # probability above which ML predicts phishing
ML_UNCERTAIN_LOWER = 0.35          # legit predictions with p(phish) in [0.35,0.5) need review

# ---- Optional AI comparison (never hardcode keys; use .env) ----
AI_API_URL = "https://api.anthropic.com/v1/messages"
AI_MODEL = os.environ.get("PHISHGUARD_AI_MODEL", "claude-sonnet-4-6")
AI_TIMEOUT_SECONDS = 30
