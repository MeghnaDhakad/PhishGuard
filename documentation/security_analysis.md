# Security Analysis

**Threats addressed**: credential harvesting, lookalike/spoofed domains, URL obfuscation (IP, shorteners, '@', punycode), prize/advance-fee lures, risky attachment references, URL-free reply-with-credentials scams.

**Safe-handling design**: URLs are parsed only (never opened or resolved); attachments never opened; no email content logged or stored; API key from `.env` only (`.env` is git-ignored); AI comparison optional; demo emails use reserved `.example` domains and the 192.0.2.0/24 documentation range (`bit.ly` appears only as inert text).

**Attacks against PhishGuard itself**: (1) evasion by rewording, images, or non-English text; (2) adversarial padding with benign words to lower the ML score; (3) lookalike domains not in the brand registry; (4) very large inputs (bodies are truncated to 5,000 characters); (5) HTML in the body is stripped, not rendered.

**Residual risks**: dataset bias (model learned corpus-specific words), uncalibrated probabilities, no SPF/DKIM/DMARC header verification, no attachment content analysis, English-only keyword lexicons, small brand registry.

**Safe responses to suspicious mail**: do not click or reply; verify through an official site or phone number; report; if credentials were entered, change passwords and enable MFA.
