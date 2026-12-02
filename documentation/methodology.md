# Methodology

1. **Dataset**: `Balanced_Dataset.csv` (198,450 rows, columns `body` and `label`). Source and licence: Phishing-Email-Detection-Dataset v2, Zenodo, DOI: 10.5281/zenodo.17314806, licensed under CC BY 4.0.; the file itself carries no provenance.
2. **Cleaning** (`models/prepare_data.py`): removed 3 missing bodies, 0 invalid labels, 3,552 exact duplicates, 1,054 too-short bodies, 25,717 near-duplicates and 237 rows whose near-duplicates had conflicting labels. Bodies truncated to 5,000 characters (the longest raw body had 4,599,644). Final: 168,106 emails (79,750 phishing/spam-labelled, 88,356 legitimate).
3. **Split**: stratified 70/15/15 -> train 117,674, validation 25,216, test 25,216. Features are fitted on training data only.
4. **Features**: TF-IDF (unigrams, max 30,000, sublinear TF) plus 17 numeric body features (URL count/length/IP/shortener/HTTP/'@', urgency, threat, reward, financial and credential-term counts, punctuation, capitalisation, digits, length). Sender and subject are not in the training data, so they are analysed by the rule engine.
5. **Models and tuning** (validation only): Naive Bayes (alpha 0.1/0.5/1.0), Logistic Regression (C 1/10, liblinear), Random Forest (100 trees on 3,000 chi-square-selected features).
6. **Selection rule**: highest validation phishing-class F1 among models with validation recall >= 0.9. Chosen: **Logistic Regression**. The test set was not used for selection.
7. **Rule engine**: sender, keyword/intent and URL analysers -> risk score (weights in `config/settings.py`).
8. **Decision policy**: `detection/final_classifier.py` (see architecture.md).

## Results (test set, n = 25,216)

| Model | Val F1 | Test accuracy | Test precision | Test recall | Test F1 | Test ROC-AUC |
|---|---|---|---|---|---|---|
| Multinomial Naive Bayes | 0.9468 | 0.9515 | 0.9670 | 0.9294 | 0.9478 | 0.9908 |
| Logistic Regression | 0.9781 | 0.9784 | 0.9754 | 0.9792 | 0.9773 | 0.9972 |
| Random Forest | 0.9674 | 0.9684 | 0.9674 | 0.9659 | 0.9667 | 0.9954 |

Chosen model confusion matrix (rows true legit / true phish; columns predicted legit / phish): [[12958, 295], [249, 11714]].
