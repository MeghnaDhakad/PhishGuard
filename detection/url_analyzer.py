"""Offline URL analysis. URLs are only PARSED - never opened, resolved or fetched."""
import re
from typing import Dict, List
from urllib.parse import urlparse

from config import lexicons as L
from detection.sender_analyzer import lookalike_brand, registered_domain

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
# Link text is only treated as a displayed web address if it has a scheme/www prefix or a real-looking TLD.
# This avoids flagging visible text such as "statement.pdf" or "Dr.Smith" as a spoofed domain.
_TEXT_HOST_RE = re.compile(r"(?:https?://|www\.)?([\w-]+(?:\.[\w-]+)*\.([a-z]{2,24}))(?![\w-])", re.I)
_DISPLAY_TLDS = {"com", "net", "org", "edu", "gov", "io", "co", "in", "info", "biz", "us", "uk", "app", "dev", "me",
                 "ai", "example", "ac", "sbi", "bank", "online", "site", "shop", "xyz", "top", "click", "support"}


def analyze_url(url: str) -> Dict:
    """Return findings for one URL. 'strong' flags are structural red flags; 'weak' are only weak hints.
    An unusual structure is evidence, not proof, of malicious intent."""
    res = {"url": url, "host": "", "strong": [], "weak": [], "malformed": False, "suspicious": False}
    if not url or not str(url).strip():
        res["malformed"] = True
        return res
    u = str(url).strip()
    candidate = u if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u) else "http://" + u
    try:
        p = urlparse(candidate)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        res["malformed"] = True
        res["weak"].append("Malformed URL (cannot be parsed)")
        res["suspicious"] = True
        return res
    if not host:
        res["malformed"] = True
        res["weak"].append("Malformed URL (no host)")
        res["suspicious"] = True
        return res
    res["host"] = host
    if _IPV4_RE.match(host) or ":" in host:
        res["strong"].append("Raw IP address used instead of a domain name")
    if host in L.URL_SHORTENERS:
        res["strong"].append(f"URL shortener ({host}) hides the real destination")
    if "@" in u.split("//", 1)[-1].split("/")[0]:
        res["strong"].append("'@' in the authority part can disguise the real host")
    if host.startswith("xn--") or ".xn--" in host:
        res["strong"].append("Punycode (internationalised) domain - possible homograph attack")
    reg = registered_domain(host)
    brand = lookalike_brand(reg)
    if brand:
        res["strong"].append(f"Domain '{reg}' resembles the trusted brand '{brand}' but is not its real domain")
    # Brand name used as a subdomain of an unrelated domain (e.g. paypal.com.evil.example)
    for b, doms in L.BRAND_DOMAINS.items():
        if reg not in doms and any(label == b for label in host.split(".")[:-2]):
            res["strong"].append(f"Brand name '{b}' appears as a subdomain of unrelated domain '{reg}'")
            break
    tld = host.rsplit(".", 1)[-1]
    if tld in L.SUSPICIOUS_TLDS:
        res["weak"].append(f"Top-level domain '.{tld}' is frequently abused (weak hint only)")
    if len(u) > 75:
        res["weak"].append(f"Long URL ({len(u)} characters)")
    if host.count(".") >= 4:
        res["weak"].append("Many subdomain levels")
    if host.count("-") >= 3:
        res["weak"].append("Several hyphens in hostname")
    if port not in (None, 80, 443):
        res["weak"].append(f"Non-standard port {port}")
    if u.lower().startswith("http://"):
        res["weak"].append("Uses HTTP, not HTTPS (HTTPS alone would not prove a site is safe)")
    if len(re.findall(r"%[0-9a-fA-F]{2}", u)) >= 3:
        res["weak"].append("Heavy percent-encoding")
    path_hits = [k for k in L.URL_PATH_KEYWORDS if k in (p.path + p.query).lower()]
    if path_hits and (res["strong"] or tld in L.SUSPICIOUS_TLDS):
        res["weak"].append("Credential-related words in path (" + ", ".join(path_hits[:3]) + ")")
    res["suspicious"] = bool(res["strong"]) or len(res["weak"]) >= 2
    return res


def analyze_urls(urls: List[str], anchors=None) -> Dict:
    """Analyse all URLs of an email plus anchor-text/href mismatches (when HTML is present)."""
    items = [analyze_url(u) for u in (urls or [])]
    mismatches = []
    for href, text in anchors or []:
        t = text or ""
        m = _TEXT_HOST_RE.search(t)
        h = analyze_url(href)["host"]
        if not (m and h):
            continue
        explicit = bool(re.match(r"\s*(?:https?://|www\.)", t, re.I))
        if not (explicit or m.group(2).lower() in _DISPLAY_TLDS):
            continue
        if registered_domain(m.group(1).lower()) != registered_domain(h):
            mismatches.append(f"Link text shows '{m.group(1)}' but points to '{h}'")
    return {
        "count": len(items), "items": items, "anchor_mismatches": mismatches,
        "any_strong": any(i["strong"] for i in items) or bool(mismatches),
        "any_suspicious": any(i["suspicious"] for i in items) or bool(mismatches),
    }
