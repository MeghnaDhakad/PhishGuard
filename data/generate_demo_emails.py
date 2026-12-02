"""Generate data/demo_emails.csv: ten FICTIONAL emails (5 phishing, 5 legitimate).
All domains use the reserved '.example' TLD or documentation IP range 192.0.2.0/24, so nothing points at
a real site. bit.ly appears only as inert text and is never opened by PhishGuard.
These emails are NOT part of the training/validation/test data."""
import pandas as pd
from config.settings import DEMO_EMAILS_CSV

# Checklist answers (manual review): c1 sender identity consistent, c2 domain legitimate,
# c3 asks for sensitive info, c4 urgency/threat (informational), c5 suspicious URL, c6 context/intent plausible
E = [
 dict(email_id="E01", sender='"Northbridge Bank Security" <alerts@northbridge-secure-login.example>',
  subject="URGENT: Your account has been suspended",
  body="Dear customer,\n\nWe detected unusual activity on your Northbridge Bank account and it has been suspended. "
       "To restore access you must verify your identity within 24 hours. Please enter your password and the OTP sent to your phone at "
       "http://northbridge-secure-login.example/verify\n\nFailure to act will result in permanent account closure.\n\nNorthbridge Security Team",
  ground_truth="Phishing", c1="No", c2="No", c3="Yes", c4="Yes", c5="Yes", c6="No",
  indicators="Lookalike domain imitating northbridgebank.example; display-name/domain mismatch; urgency (24 hours); threat of closure; asks for password and OTP; credential-harvesting URL",
  explanation="Classic credential-harvesting email impersonating a bank with a lookalike domain, urgency and a request for password and OTP."),
 dict(email_id="E02", sender="Prize Desk <winner@mega-rewards.example>",
  subject="Congratulations! You have won a 500 gift card",
  body="Congratulations! You have won a gift card worth 500 in our monthly lottery.\n\nTo claim your reward within 24 hours, visit "
       "http://192.0.2.45/claim and provide your card number so we can cover the shipping fee.\n\nClaim now - this offer expires today!",
  ground_truth="Phishing", c1="No", c2="No", c3="Yes", c4="Yes", c5="Yes", c6="No",
  indicators="Unsolicited prize; raw IP address URL; asks for card number; urgency; unknown sender domain",
  explanation="Advance-fee/prize scam: unsolicited reward, raw-IP link and a request for card details."),
 dict(email_id="E03", sender='"SkyRoute Airlines Refunds" <refunds@skyroute-refunds.example>',
  subject="Refund for cancelled flight SR-2291",
  body="Dear passenger,\n\nYour flight SR-2291 was cancelled and a refund is pending. Please open the attached Refund_Form.html, enter your "
       "bank account number and card number, and submit within 48 hours. Questions: https://bit.ly/skyroute-refund-demo\n\nSkyRoute Customer Care",
  ground_truth="Phishing", c1="No", c2="No", c3="Yes", c4="Yes", c5="Yes", c6="No",
  indicators="Lookalike domain (skyroute-refunds vs skyroute-airlines); risky HTML attachment; URL shortener; asks for bank and card details; deadline",
  explanation="Refund lure with an HTML attachment form and shortened link harvesting financial details from a non-official domain."),
 dict(email_id="E04", sender='"Microsoft 365 Admin" <admin@micros0ft-office365.example>',
  subject="Shared document: Q4 budget review",
  body="Hello,\n\nA colleague shared the document 'Q4 budget review' with you.\n\nOpen it here: https://micros0ft-office365.example/share/q4-budget\n\n"
       "You will be asked to sign in with your work account to view it.\n\nMicrosoft 365",
  ground_truth="Phishing", c1="No", c2="No", c3="Yes", c4="No", c5="Yes", c6="No",
  indicators="Lookalike domain micros0ft (zero for 'o'); display-name/domain mismatch; sign-in page behind link; no urgency (subtle)",
  explanation="Subtle phishing with no urgency or threats; the only clues are the digit-substituted domain and the login link."),
 dict(email_id="E05", sender='"University IT Support" <it.support.upes@gmail.com>',
  subject="Your mailbox is almost full",
  body="Dear student,\n\nYour mailbox has exceeded its storage quota and will stop receiving mail. To increase your quota, reply to this email "
       "with your username and password and we will upgrade your account immediately.\n\nIT Support Desk",
  ground_truth="Phishing", c1="No", c2="No", c3="Yes", c4="Yes", c5="No", c6="No",
  indicators="Official-sounding sender on a free mail provider; asks to reply with username and password; no links (URL-free phishing)",
  explanation="Credential theft by reply: no URL at all, so URL checks cannot help; sender and request are the evidence."),
 dict(email_id="E06", sender='"Northbridge Bank" <alerts@northbridgebank.example>',
  subject="Your October statement is ready",
  body="Dear customer,\n\nYour October account statement is now available. Sign in to the Northbridge Bank app or visit "
       "https://northbridgebank.example/statements to view it.\n\nFor your security, never share your password or OTP with anyone. "
       "Northbridge Bank will never ask for them by email.\n\nRegards,\nNorthbridge Bank",
  ground_truth="Legitimate", c1="Yes", c2="Yes", c3="No", c4="No", c5="No", c6="Yes",
  indicators="None (security warning mentions password/OTP only to tell customers not to share them)",
  explanation="Routine statement notice from the bank's own domain; mentions credentials only in a warning. Tests false positives."),
 dict(email_id="E07", sender='"LearnHub" <no-reply@learnhub.example>',
  subject="Reset your LearnHub password",
  body="Hi Tanya,\n\nWe received a request to reset your LearnHub password. Use the link below within 2 hours to choose a new password:\n\n"
       "https://learnhub.example/reset?token=abc123\n\nIf you did not request this, you can ignore this email and your password will not change.",
  ground_truth="Legitimate", c1="Yes", c2="Yes", c3="No", c4="No", c5="No", c6="Yes",
  indicators="None (user-initiated reset from the service's own domain; no credentials requested by email)",
  explanation="Legitimate transactional email. Wording ('reset your password') resembles phishing text, so it is a hard negative."),
 dict(email_id="E08", sender='"Dr. Anita Sharma" <anita.sharma@ddn.upes.ac.in>',
  subject="Reminder: PBL submission due 21 November",
  body="Dear students,\n\nThis is a reminder that the Cryptography and Network Security PBL report and presentation are due on 21 November. "
       "Please upload your files to the course portal as soon as possible. Late submissions will not be accepted.\n\nRegards,\nDr. Sharma",
  ground_truth="Legitimate", c1="Yes", c2="Yes", c3="No", c4="Yes", c5="No", c6="Yes",
  indicators="None (urgent wording only; no request for credentials, no links)",
  explanation="Legitimate deadline reminder. Urgency alone does not make an email phishing."),
 dict(email_id="E09", sender='"CampusCart Orders" <orders@campuscart.example>',
  subject="Your order CC-48213 has shipped",
  body="Hi,\n\nGood news - your order CC-48213 has shipped and should arrive on Monday. Track it at https://campuscart.example/track/CC-48213\n\n"
       "The attached invoice (PDF) is for your records. No action is needed.\n\nThanks for shopping with CampusCart.",
  ground_truth="Legitimate", c1="Yes", c2="Yes", c3="No", c4="No", c5="No", c6="Yes",
  indicators="None (shipping notice with a link on the retailer's own domain)",
  explanation="Normal order notification; mentions an attached invoice, which keyword rules may over-react to."),
 dict(email_id="E10", sender='"LearnHub Events" <newsletter@learnhub.example>',
  subject="This week at LearnHub: workshops and talks",
  body="Hello,\n\nThis week's events: an intro to data science (Tuesday) and a cybersecurity careers talk (Thursday).\n\n"
       "Early-bird registration is a limited time offer: https://bit.ly/learnhub-events-demo\n\nYou are receiving this newsletter because you subscribed. Unsubscribe any time in your account settings.",
  ground_truth="Legitimate", c1="Yes", c2="Yes", c3="No", c4="Yes", c5="Yes", c6="Yes",
  indicators="None of concern (newsletter uses a URL shortener and marketing urgency, both common in legitimate bulk mail)",
  explanation="Legitimate newsletter that deliberately contains a shortener and 'limited time' wording - a likely rule-engine false positive."),
]


def checklist_verdict(r) -> str:
    """Predefined verification checklist (applied by humans; coded here so it can be tested):
    identity failure (sender inconsistent OR domain not legitimate) AND harm signal
    (sensitive-info request OR suspicious URL OR implausible context) => Phishing. Urgency alone is never decisive."""
    identity_fail = r["c1"] == "No" or r["c2"] == "No"
    harm = r["c3"] == "Yes" or r["c5"] == "Yes" or r["c6"] == "No"
    return "Phishing" if identity_fail and harm else "Legitimate"


def main():
    df = pd.DataFrame(E)
    df["urls"] = df["body"].str.findall(r"(?:https?://)[^\s]+|bit\.ly/[^\s]+").map(lambda x: " | ".join(x))
    df["checklist_verdict"] = df.apply(checklist_verdict, axis=1)
    df["checklist_matches_label"] = df["checklist_verdict"] == df["ground_truth"]
    DEMO_EMAILS_CSV.write_text(df.to_csv(index=False))
    print(df[["email_id", "ground_truth", "checklist_verdict", "checklist_matches_label"]])


if __name__ == "__main__":
    main()
