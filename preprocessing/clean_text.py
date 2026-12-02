"""Text cleaning shared by training and inference (must be identical in both)."""
import re
from config.settings import MAX_BODY_CHARS

_TAG_RE = re.compile(r"<[^>]{0,500}>")
_URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_NUM_RE = re.compile(r"\d+")
_WS_RE = re.compile(r"\s+")
_NONWORD_RE = re.compile(r"[^a-z_\s]")


def clean_text(text) -> str:
    """Lowercase, strip HTML, replace URLs/emails/numbers with tokens, collapse whitespace."""
    if text is None or (isinstance(text, float) and text != text):
        return ""
    text = str(text)[:MAX_BODY_CHARS]
    text = _TAG_RE.sub(" ", text)
    text = _URL_RE.sub(" urltoken ", text)
    text = _EMAIL_RE.sub(" emailtoken ", text)
    text = text.lower()
    text = _NUM_RE.sub(" numtoken ", text)
    text = _NONWORD_RE.sub(" ", text)
    return _WS_RE.sub(" ", text).strip()


def normalise_label(value):
    """Map raw labels (0/1, '0.0', 'phishing', 'legitimate', ...) to 1 (phishing) / 0 (legitimate).
    Returns None for invalid values."""
    if value is None:
        return None
    s = str(value).strip().lower()
    if s in {"1", "1.0", "phishing", "phish", "spam", "malicious", "phishing email"}:
        return 1
    if s in {"0", "0.0", "legitimate", "legit", "ham", "safe", "safe email", "benign"}:
        return 0
    return None
