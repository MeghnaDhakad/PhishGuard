"""Build the ten-email comparison table: Ground Truth | ML | Rules | AI | Correct?"""
import pandas as pd

from ai import ai_classifier
from config import settings as S

VALID_PREDICTIONS = {"Phishing", "Legitimate", "Suspicious"}


def load_manual_ai(path=None) -> pd.DataFrame:
    """Manual AI classifications (CSV columns: email_id, ai_tool, ai_prediction, ai_indicators, ai_explanation, verified_by_students)."""
    path = path or S.AI_CLASSIFICATIONS_CSV
    cols = ["email_id", "ai_tool", "ai_prediction", "ai_indicators", "ai_explanation", "verified_by_students", "student_correction"]
    if not path.exists():
        return pd.DataFrame(columns=cols)
    try:
        df = pd.read_csv(path, dtype=str).fillna("")
    except (pd.errors.EmptyDataError, pd.errors.ParserError):   # zero-byte or malformed file
        return pd.DataFrame(columns=cols)
    for c in cols:
        if c not in df.columns:
            df[c] = ""
    return df


def get_ai_predictions(demo: pd.DataFrame, use_api: bool = False):
    """Return ({email_id: dict}, source_description). API is used only if requested AND configured;
    per-email API failures fall back to the manual CSV."""
    manual = load_manual_ai()
    manual_map = {}
    for rec in manual.to_dict("records"):
        pred = str(rec.get("ai_prediction", "")).strip().capitalize()
        if pred and pred not in VALID_PREDICTIONS:
            raise ValueError(f"Invalid ai_prediction {rec.get('ai_prediction')!r} for {rec.get('email_id')!r}: "
                             "use Phishing, Legitimate or Suspicious.")
        if pred:
            manual_map[str(rec["email_id"]).strip().upper()] = {"prediction": pred,
                                           "indicators": [rec["ai_indicators"]] if rec.get("ai_indicators") else [],
                                           "explanation": rec.get("ai_explanation", ""), "tool": rec.get("ai_tool", "manual")}
    out, source = {}, "manual CSV"
    for row in demo.itertuples():
        if use_api and ai_classifier.api_configured():
            try:
                res = ai_classifier.classify_email(row.sender, row.subject, row.body)
                res["tool"] = "LLM API"
                out[row.email_id] = res
                source = "API (with CSV fallback)"
                continue
            except ai_classifier.AIUnavailableError:
                pass
        if row.email_id.strip().upper() in manual_map:
            out[row.email_id] = manual_map[row.email_id.strip().upper()]
    return out, source
