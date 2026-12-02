"""Train, tune (on validation only), compare and save the PhishGuard models.

Run:  python -m models.train_model
Outputs: models/saved/*.joblib, evaluation/reports/{dataset_report,model_report}.json, fp_fn_samples.csv
"""
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_selection import SelectKBest, chi2
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import MaxAbsScaler

from config import settings as S
from models.prepare_data import load_and_clean, save_report, split
from preprocessing.clean_text import clean_text
from preprocessing.feature_extraction import NUMERIC_FEATURE_NAMES, NumericFeatures


def build_feature_union() -> FeatureUnion:
    return FeatureUnion([
        ("tfidf", TfidfVectorizer(preprocessor=clean_text, max_features=S.TFIDF_MAX_FEATURES, min_df=3,
                                  sublinear_tf=True, token_pattern=r"(?u)\b[a-z_]{2,}\b", dtype=np.float32)),
        ("num", Pipeline([("extract", NumericFeatures()), ("scale", MaxAbsScaler())])),
    ])


def metrics(y, pred, prob):
    cm = confusion_matrix(y, pred, labels=[0, 1])
    fpr, tpr, _ = roc_curve(y, prob)
    idx = np.linspace(0, len(fpr) - 1, min(200, len(fpr))).astype(int)
    return {
        "accuracy": accuracy_score(y, pred), "precision": precision_score(y, pred), "recall": recall_score(y, pred),
        "f1": f1_score(y, pred), "roc_auc": roc_auc_score(y, prob), "brier": brier_score_loss(y, prob),
        "confusion_matrix": cm.tolist(), "roc_fpr": fpr[idx].tolist(), "roc_tpr": tpr[idx].tolist(),
    }


def main():
    t0 = time.time()
    df, ds_rep = load_and_clean()
    train, val, test = split(df)
    ds_rep["split_sizes"] = {"train": len(train), "validation": len(val), "test": len(test)}
    ds_rep["split_class_counts"] = {n: {"legitimate": int((d.label == 0).sum()), "phishing": int((d.label == 1).sum())}
                                     for n, d in (("train", train), ("validation", val), ("test", test))}
    ds_rep["median_body_chars"] = int(df["body"].str.len().median())
    ds_rep["numeric_features"] = NUMERIC_FEATURE_NAMES
    ds_rep["tfidf_max_features"] = S.TFIDF_MAX_FEATURES
    print("dataset prepared", ds_rep["final_rows"], flush=True)
    del df
    import gc; gc.collect()

    # Features are fitted on TRAIN ONLY (no leakage from validation/test)
    feats = build_feature_union()
    Xtr = feats.fit_transform(train["body"]); Xva = feats.transform(val["body"]); Xte = feats.transform(test["body"])
    ytr, yva, yte = train["label"].values, val["label"].values, test["label"].values
    names = list(feats.named_transformers["tfidf"].get_feature_names_out()) if hasattr(feats, "named_transformers") else \
        list(feats.transformer_list[0][1].get_feature_names_out())
    names += NUMERIC_FEATURE_NAMES
    print("feature matrix", Xtr.shape, f"{time.time()-t0:.0f}s", flush=True)

    selector = SelectKBest(chi2, k=min(S.RF_SELECTED_FEATURES, Xtr.shape[1])).fit(Xtr, ytr)
    candidates = {
        "Multinomial Naive Bayes": [("alpha", a, MultinomialNB(alpha=a)) for a in (0.1, 0.5, 1.0)],
        "Logistic Regression": [("C", c, LogisticRegression(C=c, max_iter=300, solver="liblinear", random_state=S.RANDOM_STATE)) for c in (1.0, 10.0)],
        "Random Forest": [("n_estimators", 100, RandomForestClassifier(n_estimators=100, min_samples_leaf=2, max_features="sqrt",
                                                                       n_jobs=-1, random_state=S.RANDOM_STATE))],
    }
    results, fitted = {}, {}
    for name, grid in candidates.items():
        best = None
        for pname, pval, clf in grid:
            t1 = time.time()
            use_sel = name == "Random Forest"
            A, B = (selector.transform(Xtr), selector.transform(Xva)) if use_sel else (Xtr, Xva)
            clf.fit(A, ytr)
            pv = clf.predict_proba(B)[:, 1]
            f1 = f1_score(yva, (pv >= S.ML_PHISHING_THRESHOLD).astype(int))
            print(f"{name} {pname}={pval} val F1={f1:.4f} ({time.time()-t1:.0f}s)", flush=True)
            if best is None or f1 > best[0]:
                best = (f1, pname, pval, clf, time.time() - t1)
        _, pname, pval, clf, secs = best
        use_sel = name == "Random Forest"
        tf = (lambda X: selector.transform(X)) if use_sel else (lambda X: X)
        pva = clf.predict_proba(tf(Xva))[:, 1]; pte = clf.predict_proba(tf(Xte))[:, 1]
        thr = S.ML_PHISHING_THRESHOLD
        results[name] = {"best_param": {pname: pval}, "train_seconds": round(secs, 1),
                         "validation": metrics(yva, (pva >= thr).astype(int), pva),
                         "test": metrics(yte, (pte >= thr).astype(int), pte)}
        fitted[name] = (clf, use_sel, pte)

    # Model selection uses VALIDATION only: highest phishing-class F1 among models with recall >= floor
    eligible = {n: r for n, r in results.items() if r["validation"]["recall"] >= S.MIN_RECALL_FOR_SELECTION} or results
    chosen = max(eligible, key=lambda n: (results[n]["validation"]["f1"], results[n]["validation"]["recall"]))
    selection = {"criterion": f"highest validation phishing-class F1 among models with validation recall >= {S.MIN_RECALL_FOR_SELECTION}; tie-break recall",
                 "chosen": chosen, "test_set_used_for_selection": False}

    S.MODEL_DIR.mkdir(parents=True, exist_ok=True)
    for name, (clf, use_sel, _) in fitted.items():
        bundle = {"name": name, "features": feats, "selector": selector if use_sel else None, "model": clf,
                  "feature_names": names, "threshold": S.ML_PHISHING_THRESHOLD}
        slug = name.lower().replace(" ", "_")
        joblib.dump(bundle, S.MODEL_DIR / f"{slug}.joblib", compress=3)
        if name == chosen:
            joblib.dump(bundle, S.FINAL_MODEL_PATH, compress=3)

    # Error analysis on the TEST set for the chosen model
    clf, use_sel, pte = fitted[chosen]
    pred = (pte >= S.ML_PHISHING_THRESHOLD).astype(int)
    err = test.assign(p_phishing=pte, predicted=pred)
    err = err[err.predicted != err.label]
    err["error_type"] = np.where(err.label == 1, "false_negative (phishing missed)", "false_positive (legitimate flagged)")
    err["snippet"] = err["body"].str.slice(0, 220).str.replace(r"\s+", " ", regex=True)
    err.groupby("error_type").head(40)[["error_type", "label", "p_phishing", "snippet"]].to_csv(S.REPORT_DIR / "fp_fn_samples.csv", index=False)

    # Top global features of the chosen model (shortcut / artefact inspection)
    top = {}
    if chosen != "Random Forest":
        coef = clf.coef_[0] if chosen == "Logistic Regression" else clf.feature_log_prob_[1] - clf.feature_log_prob_[0]
        o = np.argsort(coef)
        top = {"legitimate": [names[i] for i in o[:25]], "phishing": [names[i] for i in o[::-1][:25]]}
    else:
        sup = np.where(selector.get_support())[0]
        imp = np.argsort(clf.feature_importances_)[::-1][:25]
        top = {"most_important_global": [names[sup[i]] for i in imp]}

    report = {"models": results, "selection": selection, "top_features_chosen_model": top,
              "total_seconds": round(time.time() - t0, 1), "threshold": S.ML_PHISHING_THRESHOLD,
              "calibration_note": "Probabilities are raw model outputs (uncalibrated); Brier score is reported for reference."}
    save_report(ds_rep, "dataset_report.json"); save_report(report, "model_report.json")
    print("CHOSEN:", chosen, flush=True)
    for n, r in results.items():
        v, t = r["validation"], r["test"]
        print(f"{n}: val P={v['precision']:.4f} R={v['recall']:.4f} F1={v['f1']:.4f} | test P={t['precision']:.4f} R={t['recall']:.4f} F1={t['f1']:.4f} AUC={t['roc_auc']:.4f}", flush=True)


if __name__ == "__main__":
    main()
