"""Keyword and domain lexicons used by the rule engine and feature extraction."""

URGENCY_TERMS = [
    "urgent", "urgently", "immediately", "right away", "act now", "act fast", "as soon as possible",
    "within 24 hours", "within 48 hours", "final notice", "final warning", "last chance",
    "expires today", "limited time", "respond now", "time sensitive", "don't delay", "do not delay",
]
THREAT_TERMS = [
    "account suspended", "account will be suspended", "account has been suspended", "suspended",
    "account closure", "will be closed", "will be terminated", "account locked", "has been locked",
    "legal action", "unauthorized access", "unauthorised access", "unusual activity",
    "suspicious activity", "security alert", "permanently disabled", "will be deactivated",
    "access will be restricted", "access restricted",
]
REWARD_TERMS = [
    "you have won", "you've won", "winner", "prize", "lottery", "congratulations", "claim your reward",
    "free gift", "gift card", "cash reward", "refund", "inheritance", "million dollars", "free iphone",
]
FINANCIAL_TERMS = [
    "bank account", "account number", "credit card", "debit card", "card number", "cvv", "wire transfer",
    "routing number", "ifsc", "upi pin", "net banking", "billing information", "payment details",
]
# Sensitive items a phisher asks for
CREDENTIAL_NOUNS = [
    "password", "passcode", "username", "login details", "login credentials", "credentials", "otp",
    "one-time password", "one time password", "verification code", "pin", "upi pin", "cvv",
    "card number", "bank details", "account number", "ssn", "social security", "aadhaar", "pan card",
    "security question",
]
REQUEST_VERBS = [
    "verify", "confirm", "update", "enter", "provide", "send", "reply", "reply with", "share", "submit",
    "re-enter", "validate", "reset", "log in", "login", "sign in",
]
NEGATION_WORDS = ["never", "do not", "don't", "dont", "will not", "won't", "not "]
ATTACHMENT_PHRASES = [
    "enable macros", "enable content", "enable editing", "open the attachment", "see attached invoice",
    "attached invoice", "attached document", "open attached", "download the attachment",
    "scanned document", "payment receipt attached",
]
RISKY_EXTENSIONS = [".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".jar", ".iso", ".lnk",
                    ".docm", ".xlsm", ".html", ".htm", ".zip", ".rar", ".msi"]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy",
}
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf", "ga", "work", "support",
                   "country", "kim", "loan", "party", "stream", "download"}
FREE_MAIL_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "proton.me",
                     "protonmail.com", "icloud.com", "rediffmail.com"}
URL_PATH_KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "wallet"]

# Trusted-organisation registry used to detect lookalike / impersonating domains.
# Maps brand keyword -> set of legitimate registered domains. Extend as needed.
# *.example domains belong to the FICTIONAL organisations used in the demo emails.
BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "office.com", "outlook.com", "live.com"},
    "google": {"google.com", "gmail.com", "youtube.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "apple": {"apple.com", "icloud.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "meta.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "upes": {"upes.ac.in", "ddn.upes.ac.in"},
    "northbridge": {"northbridgebank.example"},
    "campuscart": {"campuscart.example"},
    "skyroute": {"skyroute-airlines.example"},
    "learnhub": {"learnhub.example"},
}
