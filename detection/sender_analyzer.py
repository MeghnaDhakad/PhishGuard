"""Sender address / domain analysis (offline)."""
import re
from typing import Dict, Optional

from config import lexicons as L
from preprocessing.email_parser import parse_sender

_SUBST = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "4": "a"})
_TWO_PART_TLDS = {"co.in", "ac.in", "co.uk", "org.uk", "com.au", "gov.in", "ac.uk", "co.jp"}


def registered_domain(host: str) -> str:
    """Approximate registered domain (handles a few common two-part TLDs; no external PSL dependency)."""
    parts = (host or "").lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _TWO_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(domain: str) -> Optional[str]:
    """Return the brand a registered domain imitates, or None. Real brand domains are never flagged."""
    domain = (domain or "").lower()
    if not domain:
        return None
    label = domain.split(".")[0]
    for brand, legit in L.BRAND_DOMAINS.items():
        if domain in legit:
            return None
    for brand, legit in L.BRAND_DOMAINS.items():
        norm = label.translate(_SUBST)
        legit_labels = {d.split(".")[0] for d in legit}
        if label in legit_labels:      # same name, different TLD (e.g. paypal.net)
            return brand
        if len(brand) >= 5 and brand in re.split(r"[-_]", norm):
            return brand               # paypal-secure.com
        if len(brand) >= 5 and brand in norm and norm != brand:
            return brand               # secure-paypal-login.com / paypalsupport.com
        for ll in legit_labels | {brand}:
            if len(ll) >= 5 and 0 < levenshtein(norm, ll) <= 2:
                return brand           # paypa1 / micros0ft / northbrldge
    return None


def analyze_sender(sender: Optional[str]) -> Dict:
    """Return sender findings: strong / weak lists and a 'suspicious' flag."""
    display, addr, domain, valid = parse_sender(sender)
    res = {"display_name": display, "address": addr, "domain": domain, "valid": valid, "strong": [], "weak": [],
           "suspicious": False, "notes": []}
    if not (sender and str(sender).strip()):
        res["weak"].append("Sender address is missing")
        res["suspicious"] = True
        return res
    if not valid:
        res["weak"].append("Sender address format is invalid")
        res["suspicious"] = True
        return res
    reg = registered_domain(domain)
    brand = lookalike_brand(reg)
    if brand:
        res["strong"].append(f"Sender domain '{reg}' imitates the trusted brand '{brand}'")
    if domain.startswith("xn--") or ".xn--" in domain:
        res["strong"].append("Sender domain uses punycode (possible homograph spoofing)")
    # Display name claims a brand but the domain is not that brand's domain
    dn = display.lower()
    for b, legit in L.BRAND_DOMAINS.items():
        if re.search(rf"\b{re.escape(b)}\b", dn) and reg not in legit:
            res["strong"].append(f"Display name mentions '{b}' but the address domain is '{reg}' (display-name/domain mismatch)")
            break
    if reg in L.FREE_MAIL_DOMAINS and re.search(r"\b(bank|support|security|admin|billing|helpdesk|payroll)\b", dn + addr.lower()):
        res["weak"].append("Official-sounding sender using a free mail provider")
    tld = domain.rsplit(".", 1)[-1]
    if tld in L.SUSPICIOUS_TLDS:
        res["weak"].append(f"Sender top-level domain '.{tld}' is frequently abused (weak hint only)")
    if domain.count("-") >= 2:
        res["weak"].append("Several hyphens in sender domain")
    if re.search(r"\d{4,}", addr.split("@")[0]):
        res["weak"].append("Local part contains a long run of digits")
    res["suspicious"] = bool(res["strong"]) or len(res["weak"]) >= 2
    return res
