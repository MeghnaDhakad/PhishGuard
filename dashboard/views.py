"""The six dashboard pages. Each function renders one page."""
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ai.comparison import get_ai_predictions
from config import settings as S
from dashboard.components import (PLOT_LAYOUT, badge, card, load_report, metric_card, need_training_msg, risk_gauge)
from detection.final_classifier import combine, to_three_class
from detection.rule_engine import analyze_email
from models.predict import ModelUnavailableError, get_model


def _counters():
    return st.session_state.setdefault("counts", {"total": 0, "Phishing": 0, "Legitimate": 0, "Suspicious": 0})


def analyse(sender, subject, body):
    """Run ML (if available) + rules + decision policy. Returns dict of all results."""
    rules = analyze_email(sender, subject, body)
    ml, ml_error = None, None
    if body and body.strip():
        try:
            ml = get_model().predict(body)
        except ModelUnavailableError as e:
            ml_error = str(e)
    final = combine(ml, rules)
    return {"rules": rules, "ml": ml, "ml_error": ml_error, "final": final}


def home():
    st.title("🛡️ PhishGuard")
    st.markdown("**AI-assisted phishing message identification and analysis** - a trained machine-learning model combined with a transparent, "
                "offline rule engine and explainable results. *Cryptography and Network Security PBL - Topic 5.*")
    c = _counters()
    cols = st.columns(4)
    with cols[0]: metric_card("Emails analysed (this session)", c["total"], "Scanner + demo runs")
    with cols[1]: metric_card("Phishing detected", c["Phishing"])
    with cols[2]: metric_card("Legitimate detected", c["Legitimate"])
    with cols[3]: metric_card("Suspicious / review", c["Suspicious"])
    st.caption("Counters are kept only in this browser session; no email content is stored or logged.")
    mr, dr = load_report("model_report.json"), load_report("dataset_report.json")
    a, b = st.columns(2)
    with a:
        st.subheader("Model information")
        if mr:
            ch = mr["selection"]["chosen"]; t = mr["models"][ch]["test"]
            card(f"<b>Selected model:</b> {ch}<br><span class='pg-muted'>Chosen on validation data, not on the test set.</span><br><br>"
                 f"Test precision {t['precision']:.3f} &nbsp;|&nbsp; recall {t['recall']:.3f} &nbsp;|&nbsp; F1 {t['f1']:.3f}<br>"
                 f"<span class='pg-muted'>Features: TF-IDF + {len(dr['numeric_features']) if dr else '?'} numeric body features. Probabilities are uncalibrated.</span>")
        else:
            need_training_msg()
    with b:
        st.subheader("Dataset information")
        if dr:
            fc = dr["final_class_counts"]
            card(f"<b>{dr['final_rows']:,}</b> cleaned emails from <code>{dr['source_file']}</code> "
                 f"(raw {dr['raw_rows']:,})<br>Phishing/spam-labelled: {fc['phishing']:,} &nbsp;|&nbsp; Legitimate: {fc['legitimate']:,}<br>"
                 "<span class='pg-muted'>Labels come from the supplied dataset; its original source/licence must be cited by the team.</span>")
        else:
            need_training_msg()


def scanner():
    st.title("Email Scanner")
    demo = pd.read_csv(S.DEMO_EMAILS_CSV, dtype=str).fillna("")
    pick = st.selectbox("Load a fictional sample (optional)", ["- none -"] + list(demo.email_id + " - " + demo.subject))
    if pick != "- none -" and st.session_state.get("loaded") != pick:
        r = demo[demo.email_id == pick.split(" - ")[0]].iloc[0]
        st.session_state.update(sender=r.sender, subject=r.subject, body=r.body, loaded=pick)
    sender = st.text_input("Sender", key="sender", placeholder='"Name" <address@domain.com>')
    subject = st.text_input("Subject", key="subject")
    body = st.text_area("Email body", key="body", height=220)
    if st.button("Scan Email", type="primary"):
        if not (body or "").strip():
            st.error("Please enter the email body to scan.")
            return
        res = analyse(sender, subject, body)
        c = _counters(); c["total"] += 1; c[to_three_class(res["final"]["verdict"])] += 1
        render_result(res)


def render_result(res):
    f, rules, ml = res["final"], res["rules"], res["ml"]
    st.markdown(f"### Final assessment: {badge(f['verdict'])}", unsafe_allow_html=True)
    for n in f["notes"]:
        (st.warning if f["disagreement"] else st.info)(n)
    st.success("**Recommended action:** " + f["recommendation"])
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Machine-learning result")
        if ml:
            card(f"{badge(ml['label'])}<br><br><b>Model:</b> {ml['model']}<br><b>P(phishing):</b> {ml['p_phishing']:.3f}"
                 "<br><span class='pg-muted'>Raw model probability - not a calibrated confidence.</span>")
            ex = ml["explanation"]
            st.caption("Terms pushing towards phishing" + (" (local contribution)" if ex["kind"] == "local" else " (global model importance - not specific to this email)"))
            st.write(", ".join(f"`{t}`" for t, _ in ex["towards_phishing"]) or "- none -")
            if ex["towards_legitimate"]:
                st.caption("Terms pushing towards legitimate"); st.write(", ".join(f"`{t}`" for t, _ in ex["towards_legitimate"]))
        else:
            st.warning(res["ml_error"] or "ML not run.")
    with c2:
        st.subheader("Rule-based result")
        st.plotly_chart(risk_gauge(rules["risk"]["score"]), width="stretch")
        st.markdown(f"{badge(rules['risk']['category'])} {rules['risk']['label']}", unsafe_allow_html=True)
        st.caption(rules["risk"]["note"])
    st.subheader("Why? Detected indicators")
    bd, rs = rules["risk"]["breakdown"], rules["risk"]["reasons"]
    if not bd:
        st.write("No rule-based indicators were triggered.")
    for k, pts in bd.items():
        with st.expander(f"{k.title()} (+{pts} points)", expanded=True):
            for r in rs.get(k, []):
                st.write("- " + r)
    t1, t2 = st.tabs(["Sender analysis", "URL analysis"])
    with t1:
        s = rules["sender"]
        st.write({"display name": s["display_name"], "address": s["address"], "domain": s["domain"], "valid format": s["valid"]})
        for x in s["strong"]: st.error(x)
        for x in s["weak"]: st.warning(x)
        if not (s["strong"] or s["weak"]): st.success("No sender red flags found.")
    with t2:
        u = rules["urls"]
        if not u["count"]: st.info("No URLs found. (URLs are only parsed, never opened.)")
        for it in u["items"]:
            st.markdown(f"**{it['url']}**")
            for x in it["strong"]: st.error(x)
            for x in it["weak"]: st.warning(x)
            if not (it["strong"] or it["weak"]): st.success("No structural red flags.")
        for m in u["anchor_mismatches"]: st.error(m)
    kw = rules["text"]
    shown = {k: v for k, v in kw.items() if isinstance(v, list) and v}
    if shown:
        st.subheader("Suspicious keywords / phrases"); st.json(shown)


def performance():
    st.title("Model Performance")
    mr = load_report("model_report.json")
    if not mr:
        return need_training_msg()
    rows = []
    for n, r in mr["models"].items():
        for split in ("validation", "test"):
            m = r[split]
            rows.append({"Model": n, "Split": split, "Accuracy": m["accuracy"], "Precision": m["precision"], "Recall": m["recall"],
                         "F1": m["f1"], "ROC-AUC": m["roc_auc"], "Brier": m["brier"]})
    df = pd.DataFrame(rows)
    st.dataframe(df.style.format({c: "{:.4f}" for c in df.columns[2:]}), width="stretch", hide_index=True)
    sel = mr["selection"]
    st.success(f"**Selected model: {sel['chosen']}.** Criterion: {sel['criterion']}. Test set used for selection: {sel['test_set_used_for_selection']}.")
    st.caption(mr["calibration_note"])
    split = st.radio("Show charts for", ["test", "validation"], horizontal=True)
    cols = st.columns(len(mr["models"]))
    for col, (n, r) in zip(cols, mr["models"].items()):
        cm = r[split]["confusion_matrix"]
        fig = px.imshow(cm, text_auto=True, x=["Pred legit", "Pred phish"], y=["True legit", "True phish"], color_continuous_scale="Blues", title=n)
        fig.update_layout(height=320, coloraxis_showscale=False, **PLOT_LAYOUT)
        col.plotly_chart(fig, width="stretch")
    roc = go.Figure()
    for n, r in mr["models"].items():
        roc.add_trace(go.Scatter(x=r[split]["roc_fpr"], y=r[split]["roc_tpr"], mode="lines", name=f"{n} (AUC {r[split]['roc_auc']:.4f})"))
    roc.add_trace(go.Scatter(x=[0, 1], y=[0, 1], mode="lines", line=dict(dash="dash", color="#64748b"), name="Chance"))
    roc.update_layout(title="ROC curves", xaxis_title="False positive rate", yaxis_title="True positive rate", height=420, **PLOT_LAYOUT)
    st.plotly_chart(roc, width="stretch")
    top = mr.get("top_features_chosen_model", {})
    if top:
        st.subheader("Top global features of the selected model")
        for k, v in top.items(): st.write(f"**{k.replace('_', ' ')}:** " + ", ".join(f"`{x}`" for x in v[:20]))
        st.caption("Inspect these for dataset artefacts: a model can learn corpus-specific words rather than phishing behaviour.")


def dataset():
    st.title("Dataset Analysis")
    dr = load_report("dataset_report.json")
    if not dr:
        return need_training_msg()
    c = st.columns(4)
    with c[0]: metric_card("Raw rows", f"{dr['raw_rows']:,}")
    with c[1]: metric_card("After cleaning", f"{dr['final_rows']:,}")
    with c[2]: metric_card("Phishing share", f"{dr['phishing_share']:.1%}")
    with c[3]: metric_card("Median body length", f"{dr['median_body_chars']:,} chars")
    left, right = st.columns(2)
    fc = dr["final_class_counts"]
    left.plotly_chart(px.pie(names=list(fc), values=list(fc.values()), title="Class distribution (cleaned)", hole=.45).update_layout(**PLOT_LAYOUT), width="stretch")
    sc = dr["split_class_counts"]
    sdf = pd.DataFrame([{"split": k, "class": c_, "count": n} for k, v in sc.items() for c_, n in v.items()])
    right.plotly_chart(px.bar(sdf, x="split", y="count", color="class", barmode="group", title="Train / validation / test").update_layout(**PLOT_LAYOUT), width="stretch")
    st.subheader("Data quality")
    q = {k: dr[k] for k in ["missing_body", "missing_label", "invalid_label", "exact_duplicate_rows_removed", "too_short_after_cleaning_removed",
                            "near_duplicates_removed", "near_duplicate_label_conflicts_removed", "max_body_chars_before_truncation"] if k in dr}
    st.table(pd.DataFrame({"check": list(q), "value": [f"{v:,}" for v in q.values()]}))
    st.subheader("Features")
    st.write(f"TF-IDF (max {dr['tfidf_max_features']:,} unigram features, fitted on training data only) plus numeric body features: " + ", ".join(f"`{f}`" for f in dr["numeric_features"]))
    st.warning("Limitations: the dataset has only body text (no sender/subject), is labelled phishing-or-spam without separating the two, and contains older email styles; "
               "results may not transfer to modern phishing. Near-duplicates were removed before splitting to limit leakage.")


def demos():
    st.title("Ten Email Demonstrations")
    demo = pd.read_csv(S.DEMO_EMAILS_CSV, dtype=str).fillna("")
    use_api = st.checkbox("Use AI API if configured (otherwise manual AI CSV is used)", value=False)
    try:
        ai, source = get_ai_predictions(demo, use_api)
    except ValueError as e:
        st.error(f"data/ai_classifications.csv problem: {e}")
        ai, source = {}, "manual CSV (invalid - ignored)"
    rows = []
    for r in demo.itertuples():
        a = analyse(r.sender, r.subject, r.body)
        rows.append({"Email ID": r.email_id, "Ground truth": r.ground_truth,
                     "ML prediction": a["ml"]["label"] if a["ml"] else "n/a", "P(phish)": round(a["ml"]["p_phishing"], 3) if a["ml"] else None,
                     "Rule score": a["rules"]["risk"]["score"], "Rule result": a["rules"]["risk"]["category"],
                     "Final verdict": a["final"]["verdict"], "AI prediction": ai.get(r.email_id, {}).get("prediction", "not provided")})
    df = pd.DataFrame(rows)
    rule_map = {"High": "Phishing", "Medium": "Suspicious", "Low": "Legitimate"}
    df["Rules (3-class)"] = df["Rule result"].map(rule_map)
    df["ML correct?"] = (df["ML prediction"] == df["Ground truth"]).map({True: "✔", False: "✘"})
    df["Rules correct?"] = (df["Rules (3-class)"] == df["Ground truth"]).map({True: "✔", False: "✘"})
    df["AI correct?"] = [("n/a" if p == "not provided" else ("✔" if p == g else "✘")) for p, g in zip(df["AI prediction"], df["Ground truth"])]
    df["Final correct?"] = [("✔" if to_three_class(v) == g else ("review" if to_three_class(v) == "Suspicious" else "✘")) for v, g in zip(df["Final verdict"], df["Ground truth"])]
    st.dataframe(df, width="stretch", hide_index=True)
    st.caption(f"AI source: {source}. 'review' = flagged Suspicious/Needs Manual Review (neither wrongly safe nor definitive).")
    sel = st.selectbox("Inspect an email", list(demo.email_id + " - " + demo.subject))
    r = demo[demo.email_id == sel.split(" - ")[0]].iloc[0]
    st.code(f"From: {r.sender}\nSubject: {r.subject}\n\n{r.body}")
    st.info(f"**Ground truth: {r.ground_truth}.** {r.explanation}  \n**Checklist indicators:** {r.indicators}")
    render_result(analyse(r.sender, r.subject, r.body))


def about():
    st.title("About and Methodology")
    st.markdown("""
**Objective.** Identify and explain phishing emails using a trained ML model, a separate rule-based engine and a transparent decision policy.

**Architecture.** Email → parser (sender, URLs) → (a) ML pipeline: cleaning → TF-IDF + numeric body features → classifier; (b) rule engine: sender, keyword/intent and URL analysers → risk score (0-100) → **decision policy** → verdict, explanation, recommended action.

**Algorithms.** Multinomial Naive Bayes, Logistic Regression and Random Forest were trained and compared. The final model is chosen on validation data by phishing-class F1 subject to a recall floor, never on accuracy alone.

**Rule engine.** Heuristic points: sender/domain 20, urgency/threat 15, credential request 25, suspicious URL 25, risky attachment reference 15 (configurable; each category counted once). Bands: 0-29 low, 30-59 medium, 60-100 high. These are heuristics, not probabilities.

**Decision policy.** ML and rules are shown separately. When they disagree the email is escalated to *Suspicious / Needs Manual Review*; no email is ever declared definitively safe.

**Security considerations.** URLs are parsed offline, never opened; attachments are never opened; no email content is logged or stored; API keys come from `.env` only; the AI comparison is optional and the system works offline.

**Limitations.** Dataset has body text only and is labelled phishing/spam together; the model can learn dataset artefacts; ML probabilities are uncalibrated; rules use English keyword lists and a small brand registry; HTTPS is treated as transport security, not trust.
""")
