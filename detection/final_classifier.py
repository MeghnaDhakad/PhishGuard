"""Transparent decision policy that combines the ML prediction with the rule-based risk analysis.

The two results are shown separately; this module never averages them. Disagreement is surfaced and
escalated to manual review. No outcome is ever presented as definitively safe.

Policy table (ML vs rules):
  ML phishing  + rules High   -> Phishing
  ML phishing  + rules Medium -> Phishing (likely)
  ML phishing  + rules Low    -> Suspicious / Needs Manual Review  (disagreement)
  ML legitimate+ rules High   -> Suspicious / Needs Manual Review  (disagreement)
  ML legitimate+ rules Medium -> Suspicious / Needs Manual Review
  ML legitimate+ rules Low    -> Likely Legitimate (if ML p(phish) < uncertainty lower bound, else review)
  ML unavailable              -> rules-only result, clearly marked
"""
from typing import Dict, Optional

from config import settings as S

REVIEW = "Suspicious / Needs Manual Review"

RECOMMENDATIONS = {
    "Phishing": "Do NOT click links, open attachments or reply. Report it to your IT/security team and delete it. "
                "If you already entered credentials, change the password and enable MFA.",
    "Phishing (likely)": "Treat as phishing: do not click links or share information. Verify via the organisation's official website or phone number, not via this email.",
    REVIEW: "Do not click links or open attachments yet. Verify the sender through an independent channel (official site/phone) and ask IT/security to review.",
    "Likely Legitimate": "No strong phishing indicators found, but no automated check is perfect. Still verify unexpected requests through official channels.",
}


def combine(ml: Optional[Dict], rules: Dict, threshold: float = None, uncertain_lower: float = None) -> Dict:
    thr = S.ML_PHISHING_THRESHOLD if threshold is None else threshold
    low = S.ML_UNCERTAIN_LOWER if uncertain_lower is None else uncertain_lower
    band = rules["risk"]["category"]
    notes, disagreement = [], False

    if ml is None:
        notes.append("ML model unavailable - result is based on rules only and is less reliable.")
        verdict = {"High": "Phishing", "Medium": REVIEW, "Low": "Likely Legitimate"}[band]
        if verdict == "Likely Legitimate":
            notes.append("Rules-only 'low risk' is weak evidence; verify through official channels.")
        return _out(verdict, notes, disagreement, None, band)

    p = ml["p_phishing"]
    ml_phish = p >= thr
    if ml_phish and band == "High":
        verdict = "Phishing"; notes.append("ML model and rule engine agree: strong phishing indicators.")
    elif ml_phish and band == "Medium":
        verdict = "Phishing (likely)"; notes.append("ML predicts phishing and rules found some supporting indicators.")
    elif ml_phish and band == "Low":
        verdict = REVIEW; disagreement = True
        notes.append("DISAGREEMENT: ML predicts phishing but the rule engine found little (rules mainly examine sender, URLs and intent phrases).")
    elif not ml_phish and band == "High":
        verdict = REVIEW; disagreement = True
        notes.append("DISAGREEMENT: rules found strong indicators although ML predicts legitimate. Rules are not allowed to be silently overridden.")
    elif not ml_phish and band == "Medium":
        verdict = REVIEW; notes.append("ML predicts legitimate but rules found moderate indicators.")
    else:
        if p >= low:
            verdict = REVIEW; notes.append(f"ML probability of phishing ({p:.2f}) is close to the decision threshold, so manual review is advised.")
        else:
            verdict = "Likely Legitimate"; notes.append("Neither ML nor rules found strong phishing indicators.")
    return _out(verdict, notes, disagreement, p, band)


def _out(verdict, notes, disagreement, p, band):
    return {"verdict": verdict, "disagreement": disagreement, "notes": notes, "recommendation": RECOMMENDATIONS[verdict],
            "ml_p_phishing": p, "rule_band": band}


def to_three_class(verdict: str) -> str:
    """Map the verdict to the project's three categories."""
    if verdict.startswith("Phishing"):
        return "Phishing"
    if verdict == "Likely Legitimate":
        return "Legitimate"
    return "Suspicious"
