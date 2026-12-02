"""Hand-crafted numeric features computed from the raw email BODY.

The training dataset contains only the body text, so these features are body-derived
(URL, keyword and style signals). Sender/subject analysis is done by the rule engine.
"""
import re
from typing import Dict, Iterable, List

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from config import lexicons as L
from config.settings import MAX_BODY_CHARS
from preprocessing.email_parser import extract_urls

_IP_HOST_RE = re.compile(r"^https?://(?:\d{1,3}\.){3}\d{1,3}", re.IGNORECASE)

NUMERIC_FEATURE_NAMES: List[str] = [
    "num_urls", "max_url_length", "has_ip_url", "has_shortener", "has_http_only_url", "has_at_in_url",
    "urgency_hits", "threat_hits", "reward_hits", "financial_hits", "credential_noun_hits",
    "exclamation_ratio", "question_ratio", "uppercase_ratio", "digit_ratio", "dollar_signs",
    "log_length",
]


def _count_terms(text_lower: str, terms: Iterable[str]) -> int:
    return sum(1 for t in terms if t in text_lower)


def extract_numeric_features(body) -> Dict[str, float]:
    """Compute the numeric feature dictionary for one raw body. All values are >= 0."""
    text = "" if body is None or (isinstance(body, float) and body != body) else str(body)[:MAX_BODY_CHARS]
    n = max(len(text), 1)
    low = text.lower()
    urls = extract_urls(text)
    hosts = [re.sub(r"^(?:https?://|www\.)", "", u, flags=re.I).split("/")[0].split(":")[0].lower() for u in urls]
    letters = sum(c.isalpha() for c in text) or 1
    return {
        "num_urls": float(min(len(urls), 20)),
        "max_url_length": float(min(max((len(u) for u in urls), default=0), 300)),
        "has_ip_url": float(any(_IP_HOST_RE.match(u) for u in urls)),
        "has_shortener": float(any(h in L.URL_SHORTENERS for h in hosts)),
        "has_http_only_url": float(any(u.lower().startswith("http://") for u in urls)),
        "has_at_in_url": float(any("@" in u for u in urls)),
        "urgency_hits": float(_count_terms(low, L.URGENCY_TERMS)),
        "threat_hits": float(_count_terms(low, L.THREAT_TERMS)),
        "reward_hits": float(_count_terms(low, L.REWARD_TERMS)),
        "financial_hits": float(_count_terms(low, L.FINANCIAL_TERMS)),
        "credential_noun_hits": float(_count_terms(low, L.CREDENTIAL_NOUNS)),
        "exclamation_ratio": min(text.count("!") / n * 100, 20.0),
        "question_ratio": min(text.count("?") / n * 100, 20.0),
        "uppercase_ratio": sum(c.isupper() for c in text) / letters,
        "digit_ratio": sum(c.isdigit() for c in text) / n,
        "dollar_signs": float(min(text.count("$"), 20)),
        "log_length": float(np.log1p(len(text))),
    }


class NumericFeatures(BaseEstimator, TransformerMixin):
    """sklearn transformer: iterable of raw bodies -> dense (n, len(NUMERIC_FEATURE_NAMES)) array."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        rows = []
        for b in X:
            f = extract_numeric_features(b)  # compute once per email
            rows.append([f[k] for k in NUMERIC_FEATURE_NAMES])
        return np.asarray(rows, dtype=float).reshape(len(rows), len(NUMERIC_FEATURE_NAMES))
