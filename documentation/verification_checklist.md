# Predefined verification checklist (independent labelling)

For each fictional email the team answers six questions *before* looking at any AI or model output.

| # | Question | Red flag when |
|---|---|---|
| C1 | Is the sender identity consistent (display name, address, claimed organisation)? | No |
| C2 | Is the sender domain legitimate (not a lookalike, free-mail impersonation or unknown)? | No |
| C3 | Does it ask for sensitive information (password, OTP, card, bank details)? | Yes |
| C4 | Is there urgency or a threat? | Informational only, never decisive |
| C5 | Is a URL suspicious (IP, shortener, lookalike, mismatch)? | Yes |
| C6 | Is the context and intent plausible (expected, user-initiated)? | No |

**Rule**: *Phishing* if (C1 = No or C2 = No) **and** (C3 = Yes or C5 = Yes or C6 = No); otherwise *Legitimate*. The rule is implemented in `data/generate_demo_emails.py` and verified by a test. The answers for each email are stored in `data/demo_emails.csv`.
