import pandas as pd
import pytest

from models.prepare_data import load_and_clean, split
from preprocessing.clean_text import clean_text, normalise_label
from preprocessing.email_parser import extract_urls, parse_email, parse_sender
from preprocessing.feature_extraction import NUMERIC_FEATURE_NAMES, NumericFeatures, extract_numeric_features


def test_clean_text_tokens_and_case():
    out = clean_text("Visit HTTP://Evil.example/x NOW! <b>win</b> 100$ mail me a@b.com")
    assert "urltoken" in out and "emailtoken" in out and "numtoken" in out and "<b>" not in out and out == out.lower()


@pytest.mark.parametrize("bad", [None, "", float("nan"), "   "])
def test_clean_text_handles_empty(bad):
    assert clean_text(bad) == ""


@pytest.mark.parametrize("raw,expected", [(1, 1), ("1.0", 1), ("Phishing", 1), (0.0, 0), ("ham", 0), ("weird", None), (None, None)])
def test_normalise_label(raw, expected):
    assert normalise_label(raw) == expected


@pytest.mark.parametrize("sender", [None, "", "   ", "not-an-email", "a@b", "@nodomain.com", "two@@x.com"])
def test_invalid_sender_formats(sender):
    assert parse_sender(sender)[3] is False


def test_valid_sender_with_display_name():
    d, a, dom, ok = parse_sender('"PayPal Support" <Help@PayPa1-Secure.com>')
    assert ok and d == "PayPal Support" and dom == "paypa1-secure.com"


def test_missing_fields_reported_and_no_crash():
    p = parse_email(None, None, None)
    assert set(p.missing_fields) == {"sender", "subject", "body"} and p.urls == []


def test_extract_urls_dedupes_and_strips_punctuation():
    assert extract_urls("go to http://a.example/x. or http://a.example/x, also www.b.example") == ["http://a.example/x", "www.b.example"]


def test_numeric_features_shape_and_nonnegative():
    X = NumericFeatures().transform(["URGENT!!! http://192.0.2.1/a", None, ""])
    assert X.shape == (3, len(NUMERIC_FEATURE_NAMES)) and (X >= 0).all()
    assert extract_numeric_features("see http://192.0.2.1/a")["has_ip_url"] == 1.0


def test_load_and_clean_dataset_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_and_clean(tmp_path / "missing.csv")


def test_load_and_clean_handles_dupes_missing_invalid(tmp_path):
    long = "this is a reasonably long legitimate message body about meeting schedules and project notes "
    rows = [(long + "A", 0), (long + "A", 0), (None, 1), ("short", 1), (long + "B unique spam offer click now http://x.example free money winner", 1),
            (long + "C", "weird")]
    p = tmp_path / "d.csv"
    pd.DataFrame(rows, columns=["body", "label"]).to_csv(p, index=False)
    df, rep = load_and_clean(p)
    assert rep["raw_rows"] == 6 and rep["missing_body"] == 1 and rep["invalid_label"] == 1
    assert rep["exact_duplicate_rows_removed"] == 1 and rep["too_short_after_cleaning_removed"] == 1
    assert set(df["label"]) <= {0, 1} and len(df) == 2


def test_split_is_stratified_and_disjoint():
    df = pd.DataFrame({"body": [f"message number {i} unique text" for i in range(1000)], "label": [i % 2 for i in range(1000)]})
    tr, va, te = split(df)
    assert not (set(tr.body) & set(te.body)) and not (set(tr.body) & set(va.body)) and not (set(va.body) & set(te.body))
    for part in (tr, va, te):
        assert abs(part.label.mean() - 0.5) < 0.03
