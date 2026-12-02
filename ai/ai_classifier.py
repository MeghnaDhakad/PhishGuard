"""Optional LLM classifier used ONLY for the academic AI-comparison step.

PhishGuard's ML model and rule engine work fully offline. This module needs ANTHROPIC_API_KEY in the
environment (.env). If it is missing or the request fails, callers fall back to the manual CSV.
"""
import json
import os
import re
from typing import Dict

import requests

from config import settings as S

PROMPT = (
    "You are a cybersecurity analyst. Classify the following FICTIONAL email as exactly one of: "
    "Phishing, Legitimate, Suspicious. Reply with JSON only, with keys: "
    '"prediction", "indicators" (list of short strings), "explanation" (max 2 sentences). '
    "Do not include a confidence value.\n\nFrom: {sender}\nSubject: {subject}\n\n{body}"
)


class AIUnavailableError(RuntimeError):
    pass


def api_configured() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))


def parse_ai_json(text: str) -> Dict:
    """Extract and validate the JSON object returned by the model."""
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        raise ValueError("AI response did not contain JSON")
    data = json.loads(m.group(0))
    pred = str(data.get("prediction", "")).strip().capitalize()
    if pred not in {"Phishing", "Legitimate", "Suspicious"}:
        raise ValueError(f"Unexpected prediction value: {pred!r}")
    return {"prediction": pred, "indicators": [str(i) for i in data.get("indicators", [])],
            "explanation": str(data.get("explanation", ""))}


def classify_email(sender: str, subject: str, body: str) -> Dict:
    """Call the API once. Raises AIUnavailableError on missing key / network / HTTP / parsing problems."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise AIUnavailableError("ANTHROPIC_API_KEY is not set")
    try:
        r = requests.post(S.AI_API_URL, timeout=S.AI_TIMEOUT_SECONDS,
                          headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                          json={"model": S.AI_MODEL, "max_tokens": 400,
                                "messages": [{"role": "user", "content": PROMPT.format(sender=sender, subject=subject, body=body)}]})
        r.raise_for_status()
        text = "".join(b.get("text", "") for b in r.json().get("content", []))
        return parse_ai_json(text)
    except requests.RequestException as e:
        raise AIUnavailableError(f"API request failed: {type(e).__name__}") from e
    except (ValueError, KeyError) as e:
        raise AIUnavailableError(f"Could not parse AI response: {e}") from e
