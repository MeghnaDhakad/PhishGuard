"""Reusable UI building blocks."""
import json
from html import escape

import plotly.graph_objects as go
import streamlit as st

from config import settings as S

PLOT_LAYOUT = dict(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font=dict(color="#e6edf7"),
                   margin=dict(l=20, r=20, t=40, b=20))
VERDICT_STYLE = {"Phishing": "pg-bad", "Phishing (likely)": "pg-bad", "Suspicious / Needs Manual Review": "pg-warn",
                 "Likely Legitimate": "pg-ok", "Low": "pg-ok", "Medium": "pg-warn", "High": "pg-bad"}


def metric_card(label, value, sub=""):
    st.markdown(f'<div class="pg-card"><div class="pg-label">{escape(str(label))}</div><div class="pg-metric">{escape(str(value))}</div>'
                f'<div class="pg-muted">{escape(str(sub))}</div></div>', unsafe_allow_html=True)


def badge(text, style=None):
    cls = style or VERDICT_STYLE.get(text, "pg-info")
    return f'<span class="pg-badge {cls}">{escape(str(text))}</span>'


def card(html_inner):
    st.markdown(f'<div class="pg-card">{html_inner}</div>', unsafe_allow_html=True)


def load_report(name):
    p = S.REPORT_DIR / name
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except json.JSONDecodeError:
        return None


def need_training_msg():
    st.warning("Evaluation reports not found. Train the model first:  `python -m models.train_model`")


def risk_gauge(score):
    fig = go.Figure(go.Indicator(mode="gauge+number", value=score, title={"text": "Heuristic risk score"},
        gauge={"axis": {"range": [0, 100]}, "bar": {"color": "#38bdf8"},
               "steps": [{"range": [0, 29.99], "color": "#14532d"}, {"range": [30, 59.99], "color": "#78350f"}, {"range": [60, 100], "color": "#7f1d1d"}]}))
    fig.update_layout(height=250, **PLOT_LAYOUT)
    return fig
