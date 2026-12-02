# PhishGuard - Final Technical Results (single source of truth)

Frozen 2026-11-24. Every number below was read from `evaluation/reports/*.json|csv`, or from a command run in this finalisation pass.
The 358 MB dataset was **not available** in this pass, so the ML pipeline was audited by reading the code and the saved outputs; nothing was retrained.

## 1. Dataset (`evaluation/reports/dataset_report.json`)
| Item | Value |
|---|---|
| Source file | `Balanced_Dataset.csv` (columns `body`, `label` only). Source: Phishing-Email-Detection-Dataset v2, Zenodo, DOI: 10.5281/zenodo.17314806; licence: CC BY 4.0.|
| Raw rows | 198,450 (label 0: 99,225; label 1: 99,222; 3 rows had no body) |
| Exact duplicates removed | 3,552 |
| Too short after cleaning (< 20 chars) | 1,054 |
| Near-duplicates removed (first 1,000 cleaned chars) | 25,717 |
| Rows belonging to near-duplicate groups with conflicting labels | 237 (key `near_duplicate_label_conflicts_removed`; this counts all rows in those groups, most already counted as near-duplicates. Net extra rows dropped: 18) |
| Final rows | **168,106** (phishing/spam 79,750 = 47.44 %; legitimate 88,356) |
| Split (stratified 70/15/15, seed 42) | train 117,674 / validation 25,216 / test 25,216 |
| Test class counts | 13,253 legitimate / 11,963 phishing |
| Truncation | bodies cut to 5,000 chars (longest raw body 4,599,644) |

**Discrepancy resolved:** the earlier chat summary quoted 3,407 exact / 25,862 near-duplicates. The JSON written by the training run says 3,552 / 25,717, and that is what the dashboard shows. Use the JSON values. (The arithmetic reconciles: 198,447 - 3,552 - 1,054 - 25,717 - 18 = 168,106.) Re-check any report/slide text that still says 3,407 / 25,862.

## 2. ML pipeline (verified from `models/prepare_data.py`, `train_model.py`, `predict.py`)
- Dedupe and cleaning happen **before** the split. Fitted on **train only**: TF-IDF (30,000 unigrams, min_df 3, sublinear TF), MaxAbsScaler, chi-square selector (3,000 features, Random Forest only).
- 17 numeric body features. Cleaning (`clean_text`) is shared by training and inference.
- Validation set used for hyperparameter choice (NB alpha in {0.1, 0.5, 1.0}; LR C in {1, 10}) and model selection. Test set only used for final reporting and error analysis (`test_set_used_for_selection: false`).
- **Random Forest was not tuned** (one configuration: 100 trees, min_samples_leaf 2).
- Selection rule: highest validation phishing-class F1 among models with validation recall >= 0.90, tie-break recall. All three models were eligible.
- Selected: **Logistic Regression**, C = 10 (liblinear, max_iter 300). C = 10 is the upper edge of a two-value grid.
- Decision threshold 0.5. Probabilities are uncalibrated (Brier score in the report is for reference).
- Label 1 = phishing/spam, 0 = legitimate; `normalise_label` is applied in training; `predict.py` returns "Phishing" when p >= threshold.
- Saved bundle `models/saved/phishguard_model.joblib` loads (LR, threshold 0.5) and predicts; precision/recall recomputed from the stored confusion matrices match the stored values.

### Validation (n = 25,216)
| Model | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|
| Naive Bayes | 0.9679 | 0.9266 | 0.9468 | 0.9906 |
| **Logistic Regression** | **0.9782** | **0.9780** | **0.9781** | **0.9974** |
| Random Forest | 0.9721 | 0.9628 | 0.9674 | 0.9958 |

### Test (n = 25,216), threshold 0.5
| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | Brier | Confusion matrix [[TN, FP], [FN, TP]] |
|---|---|---|---|---|---|---|---|
| Naive Bayes | 0.9515 | 0.9670 | 0.9294 | 0.9478 | 0.9908 | 0.0363 | [[12874, 379], [845, 11118]] |
| **Logistic Regression** | **0.9784** | **0.9754** | **0.9792** | **0.9773** | **0.9972** | 0.0163 | [[12958, 295], [249, 11714]] |
| Random Forest | 0.9684 | 0.9674 | 0.9659 | 0.9667 | 0.9954 | 0.0382 | [[12864, 389], [408, 11555]] |

(Earlier chat figures of ROC-AUC 0.997 / 0.995 / 0.991 are these values rounded to 3 dp.)
Training wall-clock recorded in the report: 440.6 s.

## 3. Rule engine and policy (verified from code and tests)
- Points: sender 20, urgency/threat 15, credential 25, URL 25, attachment 15, cap 100; partial 10/8/12 for weak sender/pressure/URL evidence; each category counted once. Bands 0-29 Low, 30-59 Medium, 60-100 High (boundaries 29/30/59/60 tested).
- Credential detection is sentence-level and negation-aware ("never share your OTP" is not flagged; E06 scores 0).
- URLs are only parsed (`urllib.parse`, regex); no network call anywhere in `detection/`. Attachments are never opened (text phrases and extensions only).
- Policy table in `detection/final_classifier.py` matches the intended table exactly; there is no averaging of ML probability and rule score. Verdict text for review cases is "Suspicious / Needs Manual Review". "Likely Legitimate" is the safest outcome and always carries a verify-through-official-channels recommendation. ML unavailable -> rules-only with a warning (High -> Phishing, Medium -> review, Low -> Likely Legitimate).

## 4. Ten fictional emails (`evaluation/reports/demo_comparison.csv`, re-run this pass)
E01-E05 phishing, E06-E10 legitimate; only `.example` domains, 192.0.2.0/24, and `bit.ly` as inert text.

| ID | Truth | ML (p) | Rules (score) | Final verdict |
|---|---|---|---|---|
| E01 | Phishing | Phishing (1.000) | High (85) | Phishing |
| E02 | Phishing | Phishing (1.000) | High (65) | Phishing |
| E03 | Phishing | Phishing (0.784) | High (100) | Phishing |
| E04 | Phishing | Phishing (0.831) | Medium (45) | Phishing (likely) |
| E05 | Phishing | Phishing (0.998) | Medium (50) | Phishing (likely) |
| E06 | Legitimate | Phishing (0.979) | Low (0) | Suspicious / Needs Manual Review |
| E07 | Legitimate | Phishing (0.623) | Low (25) | Suspicious / Needs Manual Review |
| E08 | Legitimate | Legitimate (0.062) | Low (15) | Likely Legitimate |
| E09 | Legitimate | Legitimate (0.017) | Low (15) | Likely Legitimate |
| E10 | Legitimate | Legitimate (0.199) | Medium (40) | Suspicious / Needs Manual Review |

- ML correct 8/10 (false positives E06, E07). Rules correct 7/10 on the strict 3-class mapping (E04, E05 only Medium; E10 Medium on a legitimate email). Final policy exactly correct 7/10; the other 3 (E06, E07, E10) went to manual review; **0 phishing emails were marked Legitimate**.
- **Caveat on ground truth:** the checklist answers (c1-c6) and ground-truth labels were written by Claude together with the emails, and the checklist rule in `generate_demo_emails.py` reproduces them. They are not an independent human labelling. The team should re-label the ten emails by hand with the checklist and record any differences.

### Post-hoc E05 disclosure (must stay in the report)
After the first demo run, E05 ("reply with your username and password") was missed by the rules, so "reply" was added as a request verb. This change was made **after seeing the demo result**. Iteration-1 results are preserved in `evaluation/reports/demo_comparison_iteration1.csv` (E05 rule score 25, final verdict Needs Manual Review, final policy 6/10). No further rule tuning was done in this pass.

## 5. AI comparison status
`data/ai_classifications.csv` is **intentionally blank**. Mechanism tested this pass: absent, zero-byte, header-only, missing-column and filled files all work; invalid values (not Phishing/Legitimate/Suspicious) raise a clear error (the dashboard shows it as a message); IDs are case-insensitive; `evaluate_demo` and the dashboard now include an AI-correct column ("n/a" until filled). The live API path (`ai/ai_classifier.py`) is **untested against the real service** (no key); only its failure handling is unit-tested. The default model string `claude-sonnet-4-6` in `config/settings.py` is unverified.

## 6. Fixes made in this pass
1. `detection/url_analyzer.py`: link-text/href mismatch fired on file names and abbreviations ("statement.pdf", "Dr.Smith"), adding 25 false URL points. Link text now counts only with a scheme/`www.` prefix or a real TLD. Real spoof ("www.paypal.com" -> evil host) still detected.
2. `ai/comparison.py`: crashed on a zero-byte or header-only CSV; now tolerated. Added value validation and ID normalisation.
3. `evaluation/evaluate_demo.py`, `dashboard/views.py`: added AI-correct column and a friendly error for an invalid CSV.
4. `dashboard/views.py`: replaced deprecated `use_container_width` with `width="stretch"`.
5. `tests/test_finalization.py`: 5 new tests.

## 7. Tests and environment
- `python -m pytest -q`: **85 passed, 0 failed** (80 existing + 5 new), about 2 s.
- Streamlit `AppTest` smoke run: all six pages render with no exceptions; a scan of a phishing-style email returns "Phishing".
- Models were trained with Python 3.12.3, scikit-learn 1.9.1, pandas 3.0.6, numpy 2.5.4, Streamlit 1.67.0, Plotly 7.1.0, pytest 9.2.0 (`requirements.txt`). This verification pass ran on Python 3.13.18, scikit-learn 1.9.1, pandas 3.0.5, numpy 2.5.3, joblib 1.6.0, Streamlit 1.67.0, Plotly 7.1.0, pytest 9.1.1; the saved models loaded and gave the same demo results.
- No TODO/FIXME in code; no API keys in the repository (a test scans for `sk-ant-` and absolute paths); `.env` is git-ignored.

## 8. Known limitations (do not hide)
1. Dataset bias: strongest legitimate terms are Enron names and mailing-list words ("enron", "vince", "perl"); phishing terms include pharma spam ("cialis", "meds"). Test F1 0.977 is in-distribution and will not carry over to modern phishing. Body only, phishing mixed with spam, dated, provenance unknown.
2. ML is overconfident on transactional legitimate mail (E06 p = 0.979, E07 p = 0.623).
3. Rule engine: English-only keywords, small brand registry, no SPF/DKIM/DMARC, no attachment analysis. Sentence-level negation can be evaded ("Do not worry, please verify your password" is skipped). Single weak sender hints (e.g. a missing sender) add 10 points.
4. Ten-email results are a tiny, author-written sample, and the rules were adjusted once after seeing it (E05). They illustrate behaviour and are not evidence of accuracy.
5. Probabilities are uncalibrated; Random Forest was not tuned; LR's C sits at the grid edge.
6. Not rerun here: model training (dataset unavailable), so training-time claims (leakage controls, timing) rest on code reading and the saved reports.
