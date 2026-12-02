# 🛡️ PhishGuard - AI-Assisted Phishing Message Identification and Analysis

University PBL project for **Cryptography and Network Security - Topic 5: Phishing Message Identification and Analysis**.

PhishGuard classifies an email as **Phishing**, **Legitimate** or **Suspicious / Needs Manual Review** by combining a *trained* scikit-learn model with a separate, offline rule-based risk engine, and explains every decision.

## Features
- Trained models (Multinomial Naive Bayes, Logistic Regression, Random Forest) compared on validation and test data; the selected model is saved with Joblib.
- Rule engine: sender/lookalike-domain, urgency/threat, credential-request (negation-aware), URL (offline parsing only) and attachment analysis; configurable 0-100 risk score.
- Transparent decision policy; ML-versus-rules disagreement goes to manual review. No email is ever declared definitively safe.
- Explainability: per-email top terms (Logistic Regression local contributions), indicator breakdown, recommended action.
- Six-page Streamlit dashboard; ten fictional demo emails with a verification checklist; optional AI-comparison module (API or manual CSV).
- 80 automated tests.

## Architecture
![architecture](evaluation/reports/fig_architecture.png)
See `documentation/architecture.md`, `methodology.md`, `security_analysis.md`.

## Technology
Python 3.12, scikit-learn, pandas, NumPy, Streamlit, Plotly, Matplotlib, Joblib, pytest.

## Setup
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env     # optional: only for the live AI-comparison feature
```

## Dataset
Place `Balanced_Dataset.csv` (columns `body`, `label`) in `data/raw/` or set `PHISHGUARD_DATASET`. The CSV is not committed (358 MB).
Attribution: Phishing-Email-Detection-Dataset v2, Zenodo, DOI: 10.5281/zenodo.17314806, licensed under CC BY 4.0.

## Train, run, test
```bash
python -m models.train_model          # ~10 min on 1 CPU; needs ~3 GB RAM; writes models/saved/ and evaluation/reports/
python -m evaluation.evaluate_demo    # ten fictional emails: ML + rules + final policy
python -m evaluation.make_charts      # figures for the report
streamlit run app.py                  # dashboard at http://localhost:8501
python -m pytest -q                   # 80 tests
```
The trained model (`models/saved/*.joblib`) is git-ignored; re-run training after cloning (or share the file separately).

## Results (this repository's actual run)
Logistic Regression (selected on validation data), test set of 25,216 emails: precision 0.975, recall 0.979, F1 0.977, ROC-AUC 0.997. Ten-email demo: ML 8/10, rules 7/10, final policy 7/10 with no phishing email marked legitimate. Full tables: `documentation/test_results.md`.

## Screenshots
`documentation/screenshots/` (home, scanner, performance, dataset, demos, about).

## Limitations
- The dataset has body text only, mixes phishing with spam, is dated, and the model learned corpus artefacts (e.g. Enron names, pharma-spam words); it over-flags legitimate transactional email.
- Probabilities are uncalibrated; keyword rules are English-only; no SPF/DKIM/DMARC header checks; attachments are never analysed.
- The live AI API path was not tested against the real service.

## Future scope
Modern sender-aware datasets, header authentication, probability calibration, transformer models, multilingual rules.

## Safety
URLs are never opened, attachments never executed, no email content is stored or logged, secrets only in `.env`.
