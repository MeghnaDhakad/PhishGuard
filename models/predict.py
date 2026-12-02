"""Load the saved model bundle and predict unseen emails (body text)."""
from typing import Dict, List, Optional

import joblib
import numpy as np

from config import settings as S


class ModelUnavailableError(RuntimeError):
    """Raised when the saved model cannot be loaded."""


class PhishingModel:
    def __init__(self, path=None):
        self.path = path or S.FINAL_MODEL_PATH
        try:
            self.bundle = joblib.load(self.path)
        except FileNotFoundError as e:
            raise ModelUnavailableError(f"Model file not found: {self.path}. Run `python -m models.train_model`.") from e
        except Exception as e:  # corrupt / incompatible pickle
            raise ModelUnavailableError(f"Model could not be loaded ({type(e).__name__}): {e}") from e
        self.name = self.bundle["name"]
        self.threshold = self.bundle.get("threshold", S.ML_PHISHING_THRESHOLD)

    def _matrix(self, bodies):
        X = self.bundle["features"].transform(bodies)
        sel = self.bundle.get("selector")
        return sel.transform(X) if sel is not None else X

    def predict_proba(self, bodies: List[str]) -> np.ndarray:
        return self.bundle["model"].predict_proba(self._matrix(bodies))[:, 1]

    def explain(self, body: str, k: int = 8) -> Dict:
        """Top terms for ONE email. LR / NB: true local contributions (weight x feature value).
        Random Forest: only GLOBAL importances of features present in the email (labelled as such)."""
        names = np.array(self.bundle["feature_names"])
        X = self.bundle["features"].transform([body])
        model = self.bundle["model"]
        sel = self.bundle.get("selector")
        if sel is not None:
            support = np.where(sel.get_support())[0]
            names, X = names[support], sel.transform(X)
        row = X.toarray()[0] if hasattr(X, "toarray") else np.asarray(X)[0]
        if hasattr(model, "coef_"):
            w, kind = model.coef_[0], "local"
        elif hasattr(model, "feature_log_prob_"):
            w, kind = model.feature_log_prob_[1] - model.feature_log_prob_[0], "local"
        else:
            w, kind = model.feature_importances_, "global"
        contrib = w * row if kind == "local" else w * (row > 0)
        order = np.argsort(contrib)[::-1]
        phish = [(str(names[i]), float(contrib[i])) for i in order[:k] if contrib[i] > 0]
        legit = [(str(names[i]), float(contrib[i])) for i in order[::-1][:k] if contrib[i] < 0] if kind == "local" else []
        return {"kind": kind, "towards_phishing": phish, "towards_legitimate": legit}

    def predict(self, body: Optional[str]) -> Dict:
        if body is None or not str(body).strip():
            raise ValueError("Email body is empty")
        p = float(self.predict_proba([str(body)])[0])
        return {"label": "Phishing" if p >= self.threshold else "Legitimate", "p_phishing": p,
                "model": self.name, "threshold": self.threshold, "explanation": self.explain(str(body))}


_cache: Dict[str, PhishingModel] = {}


def get_model() -> PhishingModel:
    """Cached loader used by the dashboard."""
    key = str(S.FINAL_MODEL_PATH)
    if key not in _cache:
        _cache[key] = PhishingModel()
    return _cache[key]
