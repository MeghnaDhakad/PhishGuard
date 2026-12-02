"""Rule-based analysis: runs sender, text and URL analysers and the risk scorer. Fully offline."""
from typing import Dict, Optional

from detection import keyword_analyzer, risk_scorer, sender_analyzer, url_analyzer
from preprocessing.email_parser import parse_email


def analyze_email(sender: Optional[str], subject: Optional[str], body: Optional[str], weights=None, partial=None, thresholds=None) -> Dict:
    """Return a dict with 'parsed', 'sender', 'text', 'urls' and 'risk' sections. Never raises on bad input."""
    parsed = parse_email(sender, subject, body)
    s = sender_analyzer.analyze_sender(sender)
    t = keyword_analyzer.analyze_text(parsed.subject, parsed.body)
    u = url_analyzer.analyze_urls(parsed.urls, parsed.anchors)
    risk = risk_scorer.score_email(s, t, u, weights, partial, thresholds)
    return {"parsed": parsed, "sender": s, "text": t, "urls": u, "risk": risk, "empty": not (parsed.body or parsed.subject)}
