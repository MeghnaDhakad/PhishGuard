import pytest

from detection.url_analyzer import analyze_url, analyze_urls


def test_ip_url_strong():
    assert any("IP" in s for s in analyze_url("http://192.0.2.45/claim")["strong"])


def test_shortener_strong():
    assert analyze_url("https://bit.ly/abc")["suspicious"]


def test_lookalike_domain_strong():
    assert analyze_url("https://micros0ft-office365.example/share")["strong"]


def test_real_brand_domain_not_flagged():
    r = analyze_url("https://www.microsoft.com/en-us/")
    assert not r["strong"] and not r["suspicious"]


def test_brand_as_subdomain_of_unrelated_domain():
    assert analyze_url("https://paypal.com.account-check.example/login")["strong"]


def test_https_alone_is_not_trusted_or_flagged():
    r = analyze_url("https://plain-site.example/page")
    assert r["strong"] == [] and not r["suspicious"]


def test_http_is_only_a_weak_hint():
    r = analyze_url("http://plain-site.example/page")
    assert r["strong"] == [] and not r["suspicious"] and r["weak"]


@pytest.mark.parametrize("bad", ["", "   ", None, "http://", "http://[::1"])
def test_malformed_urls_do_not_crash(bad):
    r = analyze_url(bad)
    assert r["malformed"] is True


def test_at_sign_and_punycode():
    assert analyze_url("http://paypal.com@evil.example/x")["strong"]
    assert analyze_url("http://xn--pypal-4ve.example/")["strong"]


def test_multiple_urls_and_anchor_mismatch():
    r = analyze_urls(["https://ok.example/a", "http://192.0.2.1/x"], anchors=[("http://192.0.2.9/p", "www.northbridgebank.example")])
    assert r["count"] == 2 and r["any_strong"] and r["anchor_mismatches"]


def test_no_urls():
    r = analyze_urls([])
    assert r["count"] == 0 and not r["any_suspicious"]
