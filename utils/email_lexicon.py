"""Shared email lexicons.

These lists are read by two different consumers that must never drift apart:

* services/email_service.py  - the deterministic rule layer
* utils/email_features.py    - the trained content model's feature extractor

They live here rather than in either caller because utils cannot import from
services without creating a cycle (services.email_service already imports
utils.feature_extractor, and the content model bridges the two).

Grouping is by the *pressure or objective* a phrase serves, so a report can
name the tactic rather than just say "words matched".
"""

import re

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".msi", ".msp", ".bat", ".cmd", ".com", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".lnk", ".hta",
    ".cpl", ".jar", ".apk", ".iso", ".img", ".dmg", ".sh",
}
MACRO_OFFICE_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".dotx"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".ace", ".cab"}

#: '.com' and '.sh' are legacy DOS executable extensions and also ordinary
#: top-level domains. Attachment *parts* can still be judged by them, but a
#: body-text scan must skip them or every link to a .com site would read as
#: an executable filename.
TEXT_SCAN_EXCLUDED_EXTENSIONS = {".com", ".sh"}

URL_IN_TEXT = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"'\]\[]+""")
DANGEROUS_SCHEMES = {"javascript", "data", "file", "jar", "ms-msdt", "search-ms", "vbscript"}

#: Public mail providers. Sent-from-here is a weak signal, kept as a small
#: nudge: ordinary people use these services for entirely legitimate mail.
FREE_MAIL_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
                     "icloud.com", "mail.ru", "gmx.com", "proton.me", "protonmail.com",
                     "yandex.com", "tutanota.com"}

# Social-engineering vocabulary, grouped by the pressure it applies so the
# report can say what kind of lure was used rather than just "words found".
PERSUASION_PATTERNS = {
    "urgency": [
        "immediately", "right now", "within 24 hours", "within 2 hours", "expires today",
        "expiring", "act now", "last warning", "final notice", "limited time",
        "time is running out", "do not delay", "respond immediately",
    ],
    "threat": [
        "will be closed", "will be suspended", "will be terminated", "permanently deleted",
        "account suspended", "account restricted", "account locked", "locked out",
        "legal action", "court summons", "report to credit", "police", "arrest warrant",
        "outstanding fine", "taxes owed", "penalty",
    ],
    "authority": [
        "security team", "fraud department", "compliance", "it department",
        "help desk", "support desk", "bank of america fraud", "paypal security",
        "account verification team", "regulatory",
    ],
    "credential": [
        "verify your account", "verify your identity", "confirm your identity",
        "validate your account", "re-enter your password", "sign in to continue",
        "update your password", "reactivate your account", "unlock your account",
        "secure your account", "one-time code", "multi-factor", "resend code",
        "verification code", "security code", "6-digit code", "six digit code",
        "your pin",
    ],
    "payment": [
        "invoice attached", "payment overdue", "wire transfer", "bank details changed",
        "new account details", "refund", "overpayment", "western union", "gift card",
        "itunes card", "crypto payment", "bitcoin", "paypal claim",
    ],
    "prize": [
        "you have been selected", "you are a winner", "claim your prize", "lottery",
        "sweepstakes", "congratulations you", "free gift", "voucher code",
    ],
}

#: Business-email-compromise layout: the ask is a changed payment
#: destination rather than a link. Detected from wording because wording is
#: all such a message offers, and because the correct response - verifying
#: the new details out of band - works whether or not the mail is forged.
PAYMENT_REDIRECT_PHRASES = [
    "wire transfer", "new account details", "bank details changed", "updated our bank",
    "new bank account", "changed our payment", "beneficiary details", "remit to",
    "prepaid voucher", "gift cards for", "our bank details have changed",
]
BILLING_PHRASES = ["invoice", "payment due", "overdue", "outstanding", "amount payable",
                   "statement of account"]

#: Phrases that promise a file. A message that refers to an attachment it
#: does not carry is either a broken send or a lure that will arrive with
#: the file in a later mail; both are worth saying out loud.
ATTACHMENT_CLAIM_PHRASES = [
    "please find attached", "find the attached", "see attached", "the attached",
    "attachment contains", "invoice attached", "document attached", "attached file",
    "resume attached", "please open the attached",
]
#: The password for a locked archive written in the mail that carries it -
#: the standard way to deliver a payload a scanning gateway cannot open.
ARCHIVE_PASSWORD_PHRASES = [
    "the password is", "password to open", "password is:", "open with the code",
    "use this code to open", "unzip password", "to extract, use", "password enclosed",
    "the code is",
]

#: The fraudulent request itself, as distinct from the pressure wording around
#: it. Business-email compromise and gift-card fraud carry no link and no
#: attachment, so a scorer that only knew how to count links, attachments and
#: tone had nothing to weigh and returned a clean verdict for a textbook scam.
#: The requested action *is* the payload of these messages.
#:
#: This list holds only wordings that cannot appear in an innocent sentence.
#: Anything that a real service might write *about* a credential - "re-enter your
#: password", "share your password", "full card number" - is deliberately absent,
#: because those strings occur in security reminders and help copy, and a
#: 30-point finding that fires on a description rather than a demand is exactly
#: the single-suspicious-phrase failure this scorer is meant to avoid. Those
#: cases go through SECRET_REQUEST_RE below, which requires a verb and can see
#: whether the sentence is an instruction or a warning.
PAYLOAD_ASK_PHRASES = [
    "gift card", "gift cards", "itunes card", "google play card", "steam card",
    "wire transfer", "wire the funds", "remit to", "western union", "moneygram",
    "send me the code", "send the codes", "read me the code", "one-time code to me",
    "forward the otp", "reply with the code", "reply with the otp", "otp to me",
    "crypto payment", "send btc", "send bitcoin", "prepaid voucher",
    "purchase on my behalf", "handle this for me", "do it discreetly",
    "claim your prize", "claim your winnings", "claiming your prize",
    "contact us to claim", "send your bank details", "processing fee to release",
]

#: A request to hand over a secret, stated as verb-plus-noun rather than as a
#: fixed phrase, because the phrasings are unbounded and the difference between
#: a fraud and a security reminder is only the verb. "Reply with your current
#: password" and "we will never ask for your current password" share the noun
#: entirely; only the action differs, and a flat phrase list cannot see that.
#:
#: The window is one clause ([^.!?\n]) so the verb and the secret have to be in
#: the same sentence, which is what makes the negation guard below meaningful.
#:
#: The verbs are ones a person uses at a recipient, not ones a service uses
#: about itself: "enter your password" is a login page, "reset your password" is
#: a feature, and matching either would accuse half of legitimate mail.
SECRET_REQUEST_RE = re.compile(
    r"\b(?:reply|respond|email|e-?mail|send|forward|message|text|pm|dm|tell|give|paste|read|"
    r"share|type|confirm|provide|attach|include)\b"
    r"[^.!?\n]{0,48}?\b"
    r"(?:password|passcode|pass\s*word|pin\s*(?:number)?|otp|o\.t\.p|"
    r"one[- ]?time\s+(?:code|password|pin|number)|verification\s+code|security\s+code|"
    r"\d+\s*[- ]?\s*(?:digit|number)\s+code|code\s+from\s+your\s+phone|"
    r"card\s+(?:number|details|information)|cvv|cvc)\b",
    re.IGNORECASE)

#: Words that turn an instruction into a warning. Real services publish the
#: exact vocabulary of a scam in order to tell you to ignore it, so a matched
#: clause carrying any of these is treated as a mention and scores nothing.
NEGATION_RE = re.compile(
    r"\b(?:never|no\s+one|nobody|don'?t|do\s+not|doesn'?t|will\s+not|won'?t|cannot|can'?t|"
    r"unable|refuse|never\s+will|only\s+ask|would\s+never|should\s+never|avoid|prevent|"
    r"report|ignore|warning|phishing|scam|fraud)\b", re.IGNORECASE)

#: Characters that end a clause, used to recover the sentence a match lived in
#: so NEGATION_RE can be judged against the right scope.
CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
