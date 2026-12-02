"""Run the ten fictional emails through ML + rules + decision policy (+ AI if provided).
Run: python -m evaluation.evaluate_demo   -> evaluation/reports/demo_comparison.csv"""
import pandas as pd

from ai.comparison import get_ai_predictions
from config import settings as S
from detection.final_classifier import combine, to_three_class
from detection.rule_engine import analyze_email
from models.predict import ModelUnavailableError, get_model

RULE_MAP = {"High": "Phishing", "Medium": "Suspicious", "Low": "Legitimate"}


def run(use_api=False) -> pd.DataFrame:
    demo = pd.read_csv(S.DEMO_EMAILS_CSV, dtype=str).fillna("")
    ai, _ = get_ai_predictions(demo, use_api)
    try:
        model = get_model()
    except ModelUnavailableError:
        model = None
    rows = []
    for r in demo.itertuples():
        rules = analyze_email(r.sender, r.subject, r.body)
        ml = model.predict(r.body) if model else None
        final = combine(ml, rules)
        rows.append({
            "email_id": r.email_id, "ground_truth": r.ground_truth,
            "ml_prediction": ml["label"] if ml else "n/a", "ml_p_phishing": round(ml["p_phishing"], 3) if ml else None,
            "rule_score": rules["risk"]["score"], "rule_category": rules["risk"]["category"], "rule_result": RULE_MAP[rules["risk"]["category"]],
            "final_verdict": final["verdict"], "final_3class": to_three_class(final["verdict"]), "disagreement": final["disagreement"],
            "ai_prediction": ai.get(r.email_id, {}).get("prediction", "not provided"),
        })
    df = pd.DataFrame(rows)
    df["ml_correct"] = df.ml_prediction == df.ground_truth
    df["rules_correct"] = df.rule_result == df.ground_truth
    df["final_correct"] = df.final_3class == df.ground_truth
    # AI column: only meaningful once students have entered independent classifications
    df["ai_correct"] = [None if p == "not provided" else p == g for p, g in zip(df.ai_prediction, df.ground_truth)]
    df["final_unsafe_error"] = (df.ground_truth == "Phishing") & (df.final_3class == "Legitimate")
    return df


if __name__ == "__main__":
    out = run()
    S.REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out.to_csv(S.REPORT_DIR / "demo_comparison.csv", index=False)
    pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30)
    print(out.drop(columns=["ml_correct", "rules_correct", "final_correct"]).to_string(index=False))
    print("\nML correct:", int(out.ml_correct.sum()), "/10 | Rules correct (3-class):", int(out.rules_correct.sum()), "/10 | Final exactly correct:",
          int(out.final_correct.sum()), "/10 | phishing wrongly 'Legitimate':", int(out.final_unsafe_error.sum()))
    n_ai = int(out.ai_correct.notna().sum())
    print("AI classifications provided:", n_ai, "/10" + (f" | AI correct: {int(out.ai_correct.fillna(False).sum())}/{n_ai}" if n_ai else " (fill data/ai_classifications.csv)"))
