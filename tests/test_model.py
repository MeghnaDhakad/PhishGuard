import pytest

from config import settings as S
from models.predict import ModelUnavailableError, PhishingModel

needs_model = pytest.mark.skipif(not S.FINAL_MODEL_PATH.exists(), reason="run `python -m models.train_model` first")


def test_missing_model_file_raises_clear_error(tmp_path):
    with pytest.raises(ModelUnavailableError):
        PhishingModel(tmp_path / "nope.joblib")


def test_corrupt_model_file_raises_clear_error(tmp_path):
    bad = tmp_path / "bad.joblib"
    bad.write_bytes(b"not a model")
    with pytest.raises(ModelUnavailableError):
        PhishingModel(bad)


@needs_model
def test_predict_returns_probability_and_label():
    m = PhishingModel()
    out = m.predict("Congratulations you have won a free prize, click the link and send your bank account number now")
    assert 0.0 <= out["p_phishing"] <= 1.0 and out["label"] in {"Phishing", "Legitimate"}
    assert out["explanation"]["kind"] in {"local", "global"}


@needs_model
def test_empty_body_rejected():
    with pytest.raises(ValueError):
        PhishingModel().predict("   ")


@needs_model
def test_model_is_deterministic():
    m = PhishingModel()
    t = "Hi team, the meeting is moved to 3pm tomorrow. Please review the attached agenda."
    assert m.predict(t)["p_phishing"] == m.predict(t)["p_phishing"]
