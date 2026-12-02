"""Keyword / intent analysis of subject and body (phrase matching, negation-aware)."""
import re
from typing import Dict, List

from config import lexicons as L


def _find(text_lower: str, terms: List[str]) -> List[str]:
    return [t for t in terms if re.search(rf"(?<![a-z]){re.escape(t)}(?![a-z])", text_lower)]


def credential_requests(text: str) -> List[str]:
    """Sentences where a request verb and a sensitive item co-occur, excluding warnings such as
    'never share your OTP' (negation-aware, so legitimate security notices are not flagged)."""
    hits = []
    for sent in re.split(r"(?<=[.!?\n])\s+", text):
        low = sent.lower()
        nouns = _find(low, L.CREDENTIAL_NOUNS)
        verbs = _find(low, L.REQUEST_VERBS)
        if not (nouns and verbs):
            continue
        if any(n in low for n in L.NEGATION_WORDS) and re.search(r"\b(never|do not|don't|dont|will not|won't)\b", low):
            continue
        hits.append(sent.strip()[:160])
    return hits


def analyze_text(subject: str, body: str) -> Dict:
    text = f"{subject or ''}\n{body or ''}"
    low = text.lower()
    out = {
        "urgency": _find(low, L.URGENCY_TERMS),
        "threat": _find(low, L.THREAT_TERMS),
        "reward": _find(low, L.REWARD_TERMS),
        "financial": _find(low, L.FINANCIAL_TERMS),
        "credential_requests": credential_requests(text),
        "attachment": _find(low, L.ATTACHMENT_PHRASES),
    }
    ext = [e for e in L.RISKY_EXTENSIONS if re.search(rf"\w{re.escape(e)}\b", low)]
    out["risky_extensions"] = ext
    out["excessive_punctuation"] = text.count("!") >= 4 or "!!" in text
    letters = [c for c in text if c.isalpha()]
    out["shouting"] = bool(letters) and sum(c.isupper() for c in letters) / len(letters) > 0.5 and len(letters) > 30
    return out
