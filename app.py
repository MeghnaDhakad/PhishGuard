"""PhishGuard - Streamlit entry point.  Run:  streamlit run app.py"""
import streamlit as st

from dashboard.styles import CSS
from dashboard import views

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="wide")
st.markdown(CSS, unsafe_allow_html=True)

PAGES = {"🏠 Home Dashboard": views.home, "📧 Email Scanner": views.scanner, "📊 Model Performance": views.performance,
         "🗂️ Dataset Analysis": views.dataset, "🧪 Ten Email Demonstrations": views.demos, "ℹ️ About & Methodology": views.about}

st.sidebar.title("🛡️ PhishGuard")
choice = st.sidebar.radio("Navigate", list(PAGES))
st.sidebar.caption("Cryptography & Network Security PBL - Topic 5")
PAGES[choice]()
