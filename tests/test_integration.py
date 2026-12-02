import re
from pathlib import Path

import pandas as pd
import pytest
import requests

from ai import ai_classifier
from ai.comparison import get_ai_predictions
from config import settings as S
from data.generate_demo_emails import checklist_verdict
from detection.final_classifier import combine, to_three_class
from detection.rule_engine import analyze_email


@pytest.fixture(scope="module")
def demo():
    return pd.read_csv(S.DEMO_EMAILS_CSV, dtype=str).fillna("")


def test_ten_demo_emails_five_and_five(demo):
    assert len(demo) == 10 and (demo.ground_truth == "Phishing").sum() == 5 and (demo.ground_truth == "Legitimate").sum() == 5
    assert demo.email_id.is_unique


def test_checklist_independently_matches_ground_truth(demo):
    assert all(checklist_verdict(r) == r["ground_truth"] for _, r in demo.iterrows())


def test_demo_emails_contain_no_real_destinations(demo):
    for body in demo.body:
        for host, path in re.findall(r"https?://([^/\s]+)(/\S*)?", body):
            ok = host.endswith(".example") or host.startswith("192.0.2.") or (host == "bit.ly" and "demo" in path)
            assert ok, host  # bit.ly appears only as inert text with a '-demo' path


def test_demo_emails_not_in_training_data_path():
    assert S.DEMO_EMAILS_CSV.parent == S.ROOT / "data" and "raw" not in S.DEMO_EMAILS_CSV.parts


def test_rules_pipeline_runs_on_all_demo_emails(demo):
    for r in demo.itertuples():
        out = analyze_email(r.sender, r.subject, r.body)
        assert 0 <= out["risk"]["score"] <= 100


@pytest.mark.skipif(not S.FINAL_MODEL_PATH.exists(), reason="model not trained")
def test_full_pipeline_with_model(demo):
    from models.predict import get_model
    m = get_model()
    for r in demo.itertuples():
        ml = m.predict(r.body)
        v = combine(ml, analyze_email(r.sender, r.subject, r.body))
        assert to_three_class(v["verdict"]) in {"Phishing", "Legitimate", "Suspicious"}


def test_ai_missing_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(ai_classifier.AIUnavailableError):
        ai_classifier.classify_email("a@b.example", "s", "b")


def test_ai_network_failure_is_handled(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    def boom(*a, **k):
        raise requests.ConnectionError("offline")
    monkeypatch.setattr(requests, "post", boom)
    with pytest.raises(ai_classifier.AIUnavailableError):
        ai_classifier.classify_email("a@b.example", "s", "b")


def test_ai_bad_json_rejected():
    with pytest.raises(ValueError):
        ai_classifier.parse_ai_json("no json here")
    with pytest.raises(ValueError):
        ai_classifier.parse_ai_json('{"prediction": "Maybe"}')
    assert ai_classifier.parse_ai_json('x {"prediction":"phishing","indicators":["a"],"explanation":"e"} y')["prediction"] == "Phishing"


def test_api_failure_falls_back_to_manual_csv(monkeypatch, tmp_path, demo):
    csv = tmp_path / "ai.csv"
    pd.DataFrame([{"email_id": "E01", "ai_tool": "X", "ai_prediction": "Phishing", "ai_indicators": "", "ai_explanation": ""}]).to_csv(csv, index=False)
    monkeypatch.setattr(S, "AI_CLASSIFICATIONS_CSV", csv)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr(requests, "post", lambda *a, **k: (_ for _ in ()).throw(requests.Timeout("t")))
    preds, _ = get_ai_predictions(demo, use_api=True)
    assert preds["E01"]["prediction"] == "Phishing" and "E02" not in preds


def test_no_hardcoded_secrets_or_absolute_paths():
    pat = re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}|/home/claude|C:\\\\Users")
    for f in S.ROOT.rglob("*.py"):
        if f.name == "test_integration.py" or ".venv" in f.parts:
            continue
        assert not pat.search(f.read_text(errors="ignore")), f
