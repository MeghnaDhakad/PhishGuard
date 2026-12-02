import pytest

from config import settings as S
from detection import risk_scorer
from detection.final_classifier import REVIEW, combine, to_three_class
from detection.keyword_analyzer import analyze_text, credential_requests
from detection.rule_engine import analyze_email
from detection.sender_analyzer import analyze_sender, lookalike_brand, registered_domain


def test_empty_email_no_crash():
    r = analyze_email("", "", "")
    assert r["empty"] and r["risk"]["score"] >= 0


def test_registered_domain_two_part_tld():
    assert registered_domain("mail.ddn.upes.ac.in") == "upes.ac.in"


def test_real_domain_not_lookalike_but_imitation_is():
    assert lookalike_brand("paypal.com") is None
    assert lookalike_brand("paypa1.com") == "paypal"
    assert lookalike_brand("secure-paypal-login.example") == "paypal"


def test_display_name_mismatch():
    s = analyze_sender('"PayPal Support" <help@random-host.example>')
    assert s["strong"] and s["suspicious"]


def test_invalid_sender_flagged():
    assert analyze_sender("not-an-email")["suspicious"]


def test_credential_request_detected_and_negation_ignored():
    assert credential_requests("Please verify your password now.")
    assert not credential_requests("Never share your password or OTP with anyone.")


def test_urgency_and_threat_detected():
    t = analyze_text("URGENT", "Your account has been suspended. Act now.")
    assert t["urgency"] and t["threat"]


def test_urgency_alone_is_not_phishing_level():
    r = analyze_email("boss@work.example", "Reminder", "Please submit the report as soon as possible.")
    assert r["risk"]["category"] == "Low"


def test_obvious_phishing_is_high():
    r = analyze_email('"PayPal" <a@paypa1-secure.example>', "URGENT account suspended",
                      "Verify your password at http://192.0.2.1/login within 24 hours. See attached invoice.zip")
    assert r["risk"]["category"] == "High" and r["risk"]["score"] <= 100


@pytest.mark.parametrize("score,cat", [(0, "Low"), (29, "Low"), (30, "Medium"), (59, "Medium"), (60, "High"), (100, "High")])
def test_risk_boundaries(score, cat):
    assert risk_scorer.categorise(score) == cat


def test_score_capped_at_100_and_weights_configurable():
    s = {"strong": ["x"], "weak": [], "suspicious": True}
    t = {"urgency": ["urgent"], "threat": [], "reward": [], "credential_requests": ["verify password"], "attachment": ["enable macros"],
         "risky_extensions": [], "excessive_punctuation": False, "shouting": False}
    u = {"any_strong": True, "any_suspicious": True, "items": [], "anchor_mismatches": []}
    assert risk_scorer.score_email(s, t, u)["score"] == 100
    heavy = dict(S.RISK_WEIGHTS, sender=90)
    assert risk_scorer.score_email(s, t, u, weights=heavy)["score"] == 100  # capped
    only_sender = risk_scorer.score_email(s, {**t, "urgency": [], "credential_requests": [], "attachment": []}, {**u, "any_strong": False, "any_suspicious": False}, weights=dict(S.RISK_WEIGHTS, sender=33))
    assert only_sender["score"] == 33


def test_no_double_counting_per_category():
    s = {"strong": ["a", "b", "c"], "weak": ["d"], "suspicious": True}
    t = analyze_text("", "")
    u = {"any_strong": False, "any_suspicious": False, "items": [], "anchor_mismatches": []}
    assert risk_scorer.score_email(s, t, u)["score"] == S.RISK_WEIGHTS["sender"]


def _rules(band):
    return {"risk": {"category": band}}


def test_contradiction_ml_legit_rules_high_goes_to_review():
    out = combine({"p_phishing": 0.05}, _rules("High"))
    assert out["verdict"] == REVIEW and out["disagreement"]


def test_contradiction_ml_phish_rules_low_goes_to_review():
    out = combine({"p_phishing": 0.97}, _rules("Low"))
    assert out["verdict"] == REVIEW and out["disagreement"]


def test_agreement_cases_and_never_definitely_safe():
    assert combine({"p_phishing": 0.9}, _rules("High"))["verdict"] == "Phishing"
    legit = combine({"p_phishing": 0.01}, _rules("Low"))
    assert legit["verdict"] == "Likely Legitimate" and "verify" in legit["recommendation"].lower()


def test_ml_near_threshold_requires_review():
    assert combine({"p_phishing": 0.40}, _rules("Low"))["verdict"] == REVIEW


def test_rules_only_mode_when_ml_missing():
    out = combine(None, _rules("High"))
    assert out["verdict"] == "Phishing" and any("unavailable" in n for n in out["notes"])
    assert to_three_class(combine(None, _rules("Medium"))["verdict"]) == "Suspicious"


def test_reply_with_credentials_is_a_credential_request():
    # Found via demo-email error analysis (E05): 'reply to this email with your username and password'
    assert credential_requests("Please reply to this email with your username and password.")
    assert not credential_requests("You can reply to this email if you have questions about your invoice.")
