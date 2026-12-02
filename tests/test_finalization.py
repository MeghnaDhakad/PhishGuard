"""Regression tests added during technical finalisation."""
import pandas as pd
import pytest

from ai import comparison
from detection.url_analyzer import analyze_urls
from evaluation import evaluate_demo


def test_filename_link_text_is_not_a_spoofed_domain():
    r = analyze_urls(["https://x.example/f"], [("https://x.example/f", "statement.pdf"), ("https://x.example/g", "Dr.Smith notes")])
    assert r["anchor_mismatches"] == []


def test_real_anchor_mismatch_still_detected():
    r = analyze_urls(["http://evil.example/x"], [("http://evil.example/x", "www.paypal.com")])
    assert r["any_strong"] and r["anchor_mismatches"]
    r = analyze_urls(["http://evil.example/x"], [("http://evil.example/x", "paypal.com")])
    assert r["anchor_mismatches"]


def _demo(): 
    return pd.DataFrame({"email_id": ["E01"], "sender": [""], "subject": [""], "body": [""]})


def test_ai_csv_zero_bytes_and_header_only(tmp_path, monkeypatch):
    f = tmp_path / "ai.csv"; f.write_text("")
    monkeypatch.setattr(comparison.S, "AI_CLASSIFICATIONS_CSV", f)
    assert comparison.get_ai_predictions(_demo())[0] == {}
    f.write_text("email_id\nE01\n")          # missing columns
    assert comparison.get_ai_predictions(_demo())[0] == {}


def test_ai_csv_filled_and_evaluated(tmp_path, monkeypatch):
    f = tmp_path / "ai.csv"
    f.write_text("email_id,ai_tool,ai_prediction\ne01,SomeAI,phishing\nE06,SomeAI,Phishing\n")
    monkeypatch.setattr(comparison.S, "AI_CLASSIFICATIONS_CSV", f)
    df = evaluate_demo.run()
    assert df.set_index("email_id").loc["E01", "ai_correct"] == True      # noqa: E712
    assert df.set_index("email_id").loc["E06", "ai_correct"] == False     # noqa: E712
    assert df.set_index("email_id").loc["E02", "ai_prediction"] == "not provided"
    assert pd.isna(df.set_index("email_id").loc["E02", "ai_correct"])


def test_ai_csv_invalid_value_rejected(tmp_path, monkeypatch):
    f = tmp_path / "ai.csv"; f.write_text("email_id,ai_prediction\nE01,maybe\n")
    monkeypatch.setattr(comparison.S, "AI_CLASSIFICATIONS_CSV", f)
    with pytest.raises(ValueError):
        comparison.get_ai_predictions(_demo())
