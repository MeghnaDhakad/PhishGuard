"""Parsing of sender addresses, URLs and anchor tags from raw email fields."""
import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

_ADDR_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$")
_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)
_ANCHOR_RE = re.compile(r"<a\s[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)


@dataclass
class ParsedEmail:
    sender_raw: str = ""
    display_name: str = ""
    address: str = ""
    domain: str = ""
    sender_valid: bool = False
    subject: str = ""
    body: str = ""
    urls: List[str] = field(default_factory=list)
    anchors: List[Tuple[str, str]] = field(default_factory=list)  # (href, visible text)
    missing_fields: List[str] = field(default_factory=list)


def parse_sender(sender: Optional[str]):
    """Return (display_name, address, domain, valid). Accepts 'Name <a@b.com>' or 'a@b.com'."""
    if not sender or not str(sender).strip():
        return "", "", "", False
    s = str(sender).strip()
    m = re.match(r"^\s*\"?([^<\"]*)\"?\s*<([^<>]+)>\s*$", s)
    display, addr = (m.group(1).strip(), m.group(2).strip()) if m else ("", s)
    am = _ADDR_RE.match(addr)
    if not am:
        return display, addr, "", False
    return display, addr, am.group(1).lower(), True


def extract_urls(text: Optional[str]) -> List[str]:
    """Find URLs in text (no network access). Trailing punctuation is stripped."""
    if not text:
        return []
    found = [u.rstrip(".,;:!?") for u in _URL_RE.findall(str(text))]
    seen, out = set(), []
    for u in found:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def extract_anchors(text: Optional[str]) -> List[Tuple[str, str]]:
    """Return (href, visible_text) pairs from HTML anchors, if the body contains HTML."""
    if not text:
        return []
    return [(h.strip(), re.sub(r"<[^>]+>", "", t).strip()) for h, t in _ANCHOR_RE.findall(str(text))]


def parse_email(sender: Optional[str], subject: Optional[str], body: Optional[str]) -> ParsedEmail:
    """Build a ParsedEmail; never raises on None / empty input."""
    display, addr, domain, valid = parse_sender(sender)
    subject = (subject or "").strip()
    body = (body or "").strip()
    missing = [n for n, v in (("sender", sender), ("subject", subject), ("body", body)) if not (v and str(v).strip())]
    urls = extract_urls(body) + [u for u in extract_urls(subject) if u not in extract_urls(body)]
    anchors = extract_anchors(body)
    for href, _ in anchors:
        if href not in urls:
            urls.append(href)
    return ParsedEmail(str(sender or ""), display, addr, domain, valid, subject, body, urls, anchors, missing)
