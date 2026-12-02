# Architecture

![architecture](../evaluation/reports/fig_architecture.png)

**Data flow**: email -> `preprocessing/email_parser.py` -> (a) `models/predict.py` (clean -> TF-IDF + numeric features -> classifier) and (b) `detection/rule_engine.py` (sender, keyword, URL analysers -> `risk_scorer.py`) -> `detection/final_classifier.py` -> Streamlit dashboard.

**Decision policy**

| ML | Rules | Verdict |
|---|---|---|
| Phishing | High | Phishing |
| Phishing | Medium | Phishing (likely) |
| Phishing | Low | Suspicious / Needs Manual Review (disagreement) |
| Legitimate | High | Suspicious / Needs Manual Review (disagreement) |
| Legitimate | Medium | Suspicious / Needs Manual Review |
| Legitimate | Low | Likely Legitimate, unless P(phishing) >= 0.35, then Needs Manual Review |
| unavailable | any | rules-only result, clearly marked |

**Module map**: `config/` settings and lexicons; `preprocessing/` cleaning, parsing, features; `models/` data prep, training, prediction; `detection/` analysers, scorer, policy; `ai/` optional LLM comparison; `evaluation/` metrics and charts; `dashboard/` UI; `tests/` 80 pytest tests.
