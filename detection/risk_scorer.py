"""Configurable heuristic risk score (0-100). Points are project-specific heuristics,
NOT statistically calibrated probabilities. Each category is counted once (no double counting)."""
from typing import Dict

from config import settings as S


def categorise(score: int, thresholds=None) -> str:
    t = thresholds or S.RISK_THRESHOLDS
    if score >= t["high"]:
        return "High"
    if score >= t["medium"]:
        return "Medium"
    return "Low"


RISK_LABELS = {"Low": "Low risk / Likely legitimate", "Medium": "Medium risk / Suspicious",
               "High": "High risk / Strong phishing indicators"}


def score_email(sender: Dict, text: Dict, urls: Dict, weights=None, partial=None, thresholds=None) -> Dict:
    """Combine analyser outputs into a score with a per-category breakdown."""
    w = weights or S.RISK_WEIGHTS
    p = partial or S.RISK_PARTIAL
    parts, reasons = {}, {}

    if sender["strong"]:
        parts["sender"], reasons["sender"] = w["sender"], sender["strong"] + sender["weak"]
    elif sender["suspicious"] or sender["weak"]:
        parts["sender"], reasons["sender"] = p["sender"], sender["weak"]

    if text["urgency"] or text["threat"]:
        parts["pressure"] = w["pressure"]
        reasons["pressure"] = [f"Urgency: {', '.join(text['urgency'][:3])}" if text["urgency"] else None,
                               f"Threat/suspension language: {', '.join(text['threat'][:3])}" if text["threat"] else None]
        reasons["pressure"] = [r for r in reasons["pressure"] if r]
    elif text["reward"] or text["excessive_punctuation"] or text["shouting"]:
        parts["pressure"] = p["pressure"]
        reasons["pressure"] = ([f"Reward/prize language: {', '.join(text['reward'][:3])}"] if text["reward"] else []) + \
                              (["Excessive punctuation"] if text["excessive_punctuation"] else []) + \
                              (["Mostly capital letters"] if text["shouting"] else [])

    if text["credential_requests"]:
        parts["credential"], reasons["credential"] = w["credential"], [f"Requests sensitive data: \"{s}\"" for s in text["credential_requests"][:2]]

    if urls["any_strong"]:
        parts["url"] = w["url"]
        reasons["url"] = [f"{i['url']}: {x}" for i in urls["items"] for x in i["strong"]] + urls["anchor_mismatches"]
    elif urls["any_suspicious"]:
        parts["url"] = p["url"]
        reasons["url"] = [f"{i['url']}: {x}" for i in urls["items"] if i["suspicious"] for x in i["weak"]]

    if text["risky_extensions"] or text["attachment"]:
        parts["attachment"] = w["attachment"]
        reasons["attachment"] = [f"Attachment phrase: {a}" for a in text["attachment"]] + [f"Risky file type: {e}" for e in text["risky_extensions"]]

    total = min(100, sum(parts.values()))
    cat = categorise(total, thresholds)
    return {"score": total, "category": cat, "label": RISK_LABELS[cat], "breakdown": parts, "reasons": reasons,
            "note": "Heuristic project score, not a calibrated probability."}
