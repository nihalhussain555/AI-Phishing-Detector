"""Email phishing analysis: structure, sender, links, wording, attachments.

Design constraints that shape this module:

* The message is parsed, never delivered or executed. Attachments are read
  only as metadata (name, declared type, size) - their bytes are never
  written to disk, unpacked, opened or scanned by a viewer.
* Every score line is tied to a concrete observation carried in the report,
  so a reader can check the reasoning against the message itself.
* Header authentication results are reported exactly as the message states
  them. If the message carries no Authentication-Results header, that is
  written as "not present in this copy", which is a fact about the file, not
  a claim that SPF failed.
* Links are scored on their text and structure plus the trained URL
  classifier. No linked page is fetched from here; that is a deliberate,
  visible choice, and the UI hands each link to the website scanner instead.
"""

import html
import logging
import re
from email import policy
from email.parser import BytesParser, Parser
from urllib.parse import unquote, urlparse

from services.explain_service import assemble, describe_url, sort_findings
from services.phishing_ml import PhishingML
from services import email_ml

from utils.email_lexicon import (
    ARCHIVE_EXTENSIONS,
    ARCHIVE_PASSWORD_PHRASES,
    ATTACHMENT_CLAIM_PHRASES,
    BILLING_PHRASES,
    CLAUSE_SPLIT_RE,
    DANGEROUS_EXTENSIONS,
    DANGEROUS_SCHEMES,
    FREE_MAIL_DOMAINS,
    MACRO_OFFICE_EXTENSIONS,
    NEGATION_RE,
    PAYLOAD_ASK_PHRASES,
    PAYMENT_REDIRECT_PHRASES,
    PERSUASION_PATTERNS,
    SECRET_REQUEST_RE,
    TEXT_SCAN_EXCLUDED_EXTENSIONS,
    URL_IN_TEXT,
)
from utils.feature_extractor import (
    COMMON_BRANDS,
    SUSPICIOUS_TLDS,
    _brand_distance,
    is_deliberate_lookalike,
)

logger = logging.getLogger(__name__)

MAX_BODY_CHARS = 200_000
MAX_LINKS_ANALYSED = 25
MAX_ATTACHMENTS_LISTED = 25

#: Points per observation. They are a transparent, tunable heuristic rather

#: than a learned model: the trained classifier scores URLs, while an email
#: verdict is assembled from header and content facts that a reader can
#: verify by eye. The reasoning list always names what was actually seen.
WEIGHTS = {
    "sender-lookalike": 34,
    "sender-brand-mismatch": 22,
    "display-name-spoof": 16,
    "reply-to-differs": 14,
    "auth-fail": 20,
    "auth-none": 10,
    "dangerous-attachment": 45,
    "macro-office-attachment": 22,
    "double-extension": 34,
    "encrypted-archive": 28,
    "password-in-body": 12,
    "attachment-claim-mismatch": 12,
    "phishing-link": 24,
    "lookalike-link": 30,
    "ip-link": 22,
    "shortened-link": 8,
    "dangerous-scheme": 18,
    "anchor-mismatch": 34,
    "hidden-text": 10,
    "persuasion-urgency": 8,
    "persuasion-threat": 10,
    "persuasion-credential": 8,
    "persuasion-payment": 8,
    "persuasion-authority": 4,
    "persuasion-prize": 12,
    "free-mail-sender": 3,
    "sender-suspicious-tld": 10,
    "link-suspicious-tld": 8,
    "payment-redirection": 30,
    "persuasion-combined": 10,
    "no-text-part": 4,
    "external-campaign-id": 4,
    "payload-ask": 30,
    "bec-pattern": 34,
    "bare-ip-credential": 20,
    "auth-fail-kit-domain": 18,
    "brand-anchor-deception": 22,
    # "content" has no fixed weight: the classifier's contribution is its
    # probability scaled to CONTENT_MAX. See the fusion block in analyse().
}

#: Which independent line of evidence a finding belongs to. Two findings in
#: the same family are one signal seen twice; two findings in different
#: families are two signals that agree, which is worth more. The score is
#: accumulated per family (see _accumulate) rather than per finding id.
FAMILY_OF = {
    "sender-lookalike": "sender", "sender-brand-mismatch": "sender",
    "display-name-spoof": "sender", "reply-to-differs": "sender",
    "sender-suspicious-tld": "sender", "free-mail-sender": "sender",
    "sender-unparseable": "sender",
    "auth-fail": "authentication", "auth-none": "authentication",
    "phishing-link": "link", "lookalike-link": "link", "ip-link": "link",
    "shortened-link": "link", "dangerous-scheme": "link",
    "anchor-mismatch": "link", "link-suspicious-tld": "link",
    "dangerous-attachment": "attachment", "macro-office-attachment": "attachment",
    "double-extension": "attachment", "encrypted-archive": "attachment",
    "password-in-body": "attachment", "attachment-claim-mismatch": "attachment",
    "persuasion-urgency": "wording", "persuasion-threat": "wording",
    "persuasion-credential": "wording", "persuasion-payment": "wording",
    "persuasion-authority": "wording", "persuasion-prize": "wording",
    "persuasion-combined": "wording", "payment-redirection": "wording",
    "hidden-text": "structure", "no-text-part": "structure",
    "external-campaign-id": "structure",
    "payload-ask": "request", "bec-pattern": "request",
    "content-model-risk": "content",
}

#: Repeated observations of the same family decay instead of stacking linearly.
#: Five lookalike links are one campaign, not five times the evidence, but they
#: are still more than one link - so the second and later hits count at
#: decreasing weight rather than at zero as before.
DECAY = (1.0, 0.45, 0.20, 0.10, 0.05)

#: A point per extra family that independently clears FLOOR. This is what
#: makes the system hybrid: agreement across unrelated evidence is the signal,
#: and a lone indicator can never reach the phishing band on its own.
CORROBORATION_BONUS = 7
FAMILY_FLOOR = 8.0

#: Score bands. Recalibrated for the family accumulator: the previous
#: thresholds were tuned against a sum-of-ids that no single message could
#: realistically reach without a typosquatting domain, which is why several
#: unambiguous phishing samples scored "Safe".
PHISHING_AT = 62
SUSPICIOUS_AT = 32

#: Points the content classifier can add, at most, when its probability is
#: certain. 34 is chosen against the bands above: it is just under
#: SUSPICIOUS_AT, so a confident model plus a thin rule trail can reach
#: "Suspicious", but it can never reach PHISHING_AT without real evidence from
#: the rules. model/email_metrics.json holds this artifact's measured transfer
#: numbers, which are poor enough to justify the low ceiling, the
#: authentication gate and the hard-evidence gate together.
CONTENT_MAX = 34

#: Below this probability the model is not distinguished enough from a coin
#: flip to be worth reporting as evidence either way.
CONTENT_PROB_FLOOR = 0.50


def _accumulate(entries: list) -> dict:
    """Fold (family, weight) pairs into one score per evidence family."""
    by_family = {}
    for family, weight in entries:
        by_family.setdefault(family, []).append(weight)
    out = {}
    for family, weights in by_family.items():
        total = 0.0
        for i, weight in enumerate(sorted(weights, reverse=True)):
            total += weight * (DECAY[i] if i < len(DECAY) else DECAY[-1])
        out[family] = round(total, 1)
    return out



def _root(host: str) -> str:
    parts = (host or "").lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "").lower()


def _filename(value: str) -> str:
    """Display-safe attachment name. Names are attacker-controlled and may
    carry paths or control characters; nothing here is ever used as a path."""
    name = unquote(str(value or "")).replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return (name or "(unnamed)")[:120]


def _decode_part(part):
    payload = part.get_payload(decode=True)
    if payload is None:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _zip_is_encrypted(payload: bytes):
    """None unless this is a ZIP, then whether its entries carry the encryption flag.

    Reads the local file header bits only - the archive is never unpacked and
    its contents are never touched. Password-protected archives matter
    because they are the standard way to carry a payload past a scanning
    gateway that cannot open it.
    """
    if len(payload) < 8 or payload[:4] != b"PK\x03\x04":
        return None
    return bool(int.from_bytes(payload[6:8], "little") & 0x1)


def parse_message(raw):
    """Parse bytes or text into a normalised view of the message."""
    if isinstance(raw, str):
        msg = Parser(policy=policy.default).parsestr(raw)
    else:
        msg = BytesParser(policy=policy.default).parsebytes(raw)

    text_parts, html_parts = [], []
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if disposition == "attachment" or (filename and part.get_content_type() not in ("text/plain", "text/html")):
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": _filename(filename),
                "content_type": part.get_content_type(),
                "size_bytes": len(payload),
                "zip_encrypted": _zip_is_encrypted(payload),
            })
            continue
        if part.get_content_type() == "text/plain":
            text_parts.append(_decode_part(part))
        elif part.get_content_type() == "text/html":
            html_parts.append(_decode_part(part))

    body_text = "\n".join(text_parts)[:MAX_BODY_CHARS]
    body_html = "\n".join(html_parts)[:MAX_BODY_CHARS]

    def header(name):
        value = msg.get(name)
        return str(value).strip() if value else None

    return {
        "from": header("From") or "",
        "to": header("To") or "",
        "subject": header("Subject") or "(no subject)",
        "date": header("Date"),
        "message_id": header("Message-ID"),
        "reply_to": header("Reply-To"),
        "return_path": header("Return-Path"),
        "sender": header("Sender"),
        "mailer": header("X-Mailer"),
        "auth_results": header("Authentication-Results"),
        "received_spf": header("Received-SPF"),
        "received_count": len(msg.get_all("Received") or []),
        "body_text": body_text,
        "body_html": body_html,
        "attachments": attachments,
    }


def _split_address(value: str):
    """Return (display_name, address) from a From/Reply-To header value."""
    value = value or ""
    match = re.search(r"<\s*([^>@]+@[^>]+?)\s*>", value)
    if match:
        address = match.group(1).strip()
        name = value[:match.start()].strip().strip('"')
        return name, address.lower()
    if "@" in value:
        return "", value.strip().lower()
    return value.strip(), ""


def extract_links(body_html: str, body_text: str) -> list:
    """Every http(s)/other link, with the anchor text shown next to it.

    Anchor-vs-target mismatch is only observable in the HTML part, so plain
    text links carry an empty anchor and are never reported as mismatched.
    """
    links, seen = [], set()

    for href, anchor in re.findall(
            r"""<a\b[^>]*?href\s*=\s*["']([^"'<>]+)["'][^>]*>(.*?)</a>""",
            body_html or "", re.IGNORECASE | re.DOTALL):
        anchor_text = re.sub(r"<[^>]+>", " ", anchor)
        anchor_text = html.unescape(re.sub(r"\s+", " ", anchor_text)).strip()[:160]
        _add_link(links, seen, href, anchor_text)

    for source in (body_text or "", re.sub(r"<[^>]+>", " ", body_html or "")):
        for found in URL_IN_TEXT.findall(source):
            _add_link(links, seen, found.rstrip(".,);]}'\""), "")

    return links


def _add_link(links, seen, href, anchor_text):
    href = html.unescape((href or "").strip())
    if not href or href in seen or href.startswith(("#", "mailto:", "tel:")):
        return
    if len(links) >= MAX_LINKS_ANALYSED:
        return
    seen.add(href)
    parsed = urlparse(href if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", href) else "http://" + href)
    links.append({
        "href": href[:400],
        "scheme": (parsed.scheme or "").lower(),
        "host": (parsed.hostname or "").lower(),
        "anchor_text": anchor_text,
    })


def _anchor_mismatch(link: dict) -> bool:
    anchor_host = ""
    text = link["anchor_text"]
    match = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/?#][^\s]*)?", text, re.IGNORECASE)
    if match:
        anchor_host = match.group(1).lower()
    elif " " not in text and "." in text and len(text) < 60:
        anchor_host = text.lower()
    if not anchor_host or not link["host"]:
        return False
    return _root(anchor_host) != _root(link["host"])


def _brand_of(domain: str):
    """Closest watched brand to a domain: (brand, distance, exact, token)."""
    if not domain:
        return None, None, False, ""
    tokens = [t for t in re.split(r"[-.]", domain) if t and t != "www"]
    best, brand, exact, token = 1.0, None, False, ""
    for candidate in tokens:
        distance, match, is_exact = _brand_distance(candidate)
        if distance < best:
            best, brand, exact, token = distance, match, is_exact, candidate
        if is_exact:
            break
    return brand, best, exact, token


def analyse_auth(message: dict) -> dict:
    """Read SPF/DKIM/DMARC verdicts the message itself declares."""
    outcomes = {}
    blob = " ".join(filter(None, [message.get("auth_results"), message.get("received_spf")]))
    for mechanism in ("spf", "dkim", "dmarc"):
        match = re.search(mechanism + r"\s*=\s*(pass|fail|softfail|neutral|temperror|permerror|none)",
                          blob, re.IGNORECASE)
        if match:
            outcomes[mechanism] = match.group(1).lower()
    return {
        "results": outcomes,
        # Distinguishes "the server said none" from "this copy has no
        # authentication header at all" - the first is evidence, the second
        # is only absence of evidence and is never scored.
        "header_present": bool(blob.strip()),
    }


def analyse(raw) -> dict:
    """Score one message and return a report in the scan-report shape."""
    message = parse_message(raw)
    findings, reasoning = [], []
    # One (family, weight) entry per risk observation. Repeats are kept, and
    # _accumulate decays them, so five malicious links read as more evidence
    # than one without counting as five times the evidence.
    scored = []
    seen_ids = set()

    def record(f_id, severity, label, detail, category="risk", weight=None):
        findings.append({"id": f_id, "severity": severity, "kind": category,
                         "label": label, "detail": detail, "evidence": ""})
        # *weight* overrides the table for the one signal whose strength is a
        # measured probability rather than a fixed judgement (the content
        # classifier). Everything else is scored from WEIGHTS so a reviewer can
        # audit the whole rule set in one place.
        weight = WEIGHTS.get(f_id, 0) if weight is None else weight
        if category == "risk" and weight:
            family = FAMILY_OF.get(f_id, "other")
            scored.append((family, weight))
            if f_id in seen_ids:
                reasoning.append(f"- {label} (+{weight}, repeat of a {family} indicator)")
            else:
                reasoning.append(f"- {label} (+{weight}, {family})")
            seen_ids.add(f_id)
        elif category == "assurance":
            reasoning.append(f"o {label}")

    # -- sender identity -------------------------------------------------
    sender_name, sender_addr = _split_address(message["from"])
    sender_domain = sender_addr.split("@")[-1] if "@" in sender_addr else ""
    sender_root = _root(sender_domain)
    brand, distance, exact, brand_token = _brand_of(sender_domain)
    sender_tokens = [t for t in re.split(r"[-.]", sender_domain) if t and t != "www"]
    # The mismatch finding is only honest when the brand appears as a whole
    # label of the sender's domain. Pure edit distance would fire "you are
    # impersonating Adobe" for 'acme' (3 edits from 'adobe'), which is noise.
    # An exact brand token that sits in the sender's own registrable domain
    # means they hold the name, so they cannot be accused of borrowing it.
    # Without this guard the mismatch branch fired on mail from paypal.com,
    # linkedin.com and amazon.in: the highest-confidence false positives in
    # the whole scorer, since it is the one claim a reader can least afford
    # to see raised against a genuine sender.
    owns_brand = bool(exact) and bool(brand) and sender_root.split(".")[0] == brand
    brand_used_as_label = bool(brand) and not owns_brand and any(brand in t for t in sender_tokens)

    body_blob = " ".join([message["subject"], message["body_text"] or
                          re.sub(r"<[^>]+>", " ", message["body_html"])]).lower()
    claimed_brands = sorted({b for b in COMMON_BRANDS
                             if re.search(r"\b" + re.escape(b) + r"\b", body_blob)})

    if brand and not exact and distance <= 0.34 and is_deliberate_lookalike(brand_token, brand, distance):
        intent = (f" The message text also names {brand}, which is the impersonation intent."
                  if brand in claimed_brands else "")
        record("sender-lookalike", "critical",
               f"Sender domain '{sender_domain}' imitates {brand}",
               f"Within {round(distance * 100)}% edit distance of the real '{brand}' domain and "
               f"not an exact match: {sender_addr}." + intent)
    elif brand_used_as_label:
        record("sender-brand-mismatch", "high",
               f"Sender uses '{brand}' without owning it",
               f"The address {sender_addr} contains '{brand}' but the registrable domain is "
               f"'{sender_root}', which {brand} does not control.")
    elif brand and not exact and distance <= 0.34:
        findings.append({"id": "loose-word-similarity", "severity": "info", "kind": "info",
                         "label": f"'{brand_token}' is close in spelling to '{brand}' but reads as a normal word",
                         "detail": "Not treated as impersonation, and not scored. Edit distance on "
                                   "short brand names collides with ordinary English words.",
                         "evidence": ""})
    if exact:
        record("sender-exact-brand", "info",
               f"Sender domain is the genuine {brand} domain",
               f"'{sender_root}' matches {brand}'s own domain exactly.", category="assurance")
    if not sender_domain:
        record("sender-unparseable", "medium", "Sender address could not be parsed",
               f"The From header reads: {message['from'][:120] or '(empty)'}")

    # Display name claiming a brand the address does not belong to.
    for claimed in claimed_brands:
        if claimed != sender_root.split(".")[0] and claimed in sender_name.lower():
            record("display-name-spoof", "high",
                   f"Display name claims '{claimed}' but the address is not theirs",
                   f'From shows "{sender_name}" sending from {sender_addr}. The visible name is '
                   "the part most readers check, and it is not bound to the address.")
            break

    reply_name, reply_addr = _split_address(message["reply_to"])
    if reply_addr and _root(reply_addr.split("@")[-1]) != sender_root:
        record("reply-to-differs", "medium",
               f"Reply-To goes to a different domain ({reply_addr})",
               "Replies would leave the thread the sender claims to belong to, which is how "
               "credential-harvesting conversations redirect the victim to an attacker inbox.")

    sender_tld = sender_domain.rsplit(".", 1)[-1] if "." in sender_domain else ""
    if sender_tld in SUSPICIOUS_TLDS:
        record("sender-suspicious-tld", "medium", f"Sender domain ends in '.{sender_tld}'",
               f"{sender_domain} sits on a suffix that is registered in bulk and rotated by "
               "campaigns far more often than established TLDs.")

    # -- authentication headers -----------------------------------------
    auth = analyse_auth(message)
    failed = [m for m, r in auth["results"].items() if r in ("fail", "softfail", "permerror")]
    if failed:
        record("auth-fail", "high",
               "Message carries failing authentication: " + ", ".join(f"{m}={auth['results'][m]}" for m in failed),
               "Reported by the server that received this copy, from its Authentication-Results "
               "header - the verdict is the receiving server's, not ours.")
    if auth["header_present"] and all(r == "none" for r in auth["results"].values()):
        record("auth-none", "medium", "Sender published no SPF/DKIM/DMARC policy",
               "The receiving server recorded 'none' for every mechanism, so nothing vouches "
               "for the sending domain.")
    if not auth["header_present"]:
        findings.append({
            "id": "auth-absent", "severity": "info", "kind": "info",
            "label": "No authentication results in this copy",
            "detail": "This .eml has no Authentication-Results or Received-SPF header, so SPF/DKIM/"
                      "DMARC cannot be reported either way. That is a gap in the file, not proof "
                      "of a forgery.",
            "evidence": ""})
        reasoning.append("o Authentication headers not present in this copy (not scored)")

    # -- links ------------------------------------------------------------
    links = extract_links(message["body_html"], message["body_text"])
    scored_links = []
    ml = PhishingML()
    for link in links:
        lexical = describe_url(link["href"])
        ml_score = ml.predict(link["href"])["risk_score"]
        entry = {
            "href": link["href"], "host": link["host"], "anchor_text": link["anchor_text"],
            "ml_risk": round(ml_score, 1),
            "indicators": [f["label"] for f in lexical if f["kind"] == "risk"],
        }
        scored_links.append(entry)

        critical_ids = {"lookalike-domain", "brand-in-subdomain", "domain-confusion", "homograph"}
        hit_ids = {f["id"] for f in lexical if f["kind"] == "risk"}
        if hit_ids & critical_ids:
            record("lookalike-link", "critical", f"Link imitates a known brand: {link['host']}",
                   "; ".join(f["detail"] for f in lexical if f["id"] in critical_ids))
        elif ml_score >= 70:
            record("phishing-link", "high", f"High-risk link: {link['host']}",
                   f"The URL classifier scores this address at {ml_score:.0f}% phishing risk. "
                   + "; ".join(f["label"] for f in lexical if f["kind"] == "risk")[:300])
        if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", link["host"]):
            record("ip-link", "medium", f"Link targets a bare IP: {link['host']}",
                   "No domain to verify against, and IP-hosted login pages are kit infrastructure.")
        if "suspicious-tld" in hit_ids:
            record("link-suspicious-tld", "medium",
                   f"Link host ends in '{link['host'].rsplit('.', 1)[-1]}'",
                   f"{link['host']} sits on a suffix recycled by campaigns far more often than "
                   "established TLDs.")
        if link["scheme"] in DANGEROUS_SCHEMES:
            record("dangerous-scheme", "high", f"Non-web link scheme '{link['scheme']}:'",
                   f"{link['href'][:120]} is not a page link. These are used to run local code "
                   "and are never followed by this scanner.")
        if _anchor_mismatch(link):
            record("anchor-mismatch", "high",
                   f"Link text says '{link['anchor_text'][:60]}' but points to {link['host']}",
                   "The visible label and the destination are different organisations - the "
                   "classic 'look at the text, click somewhere else' layout.")
        if "hidden-destination" in hit_ids:
            record("shortened-link", "low", f"Shortened link ({link['host']})",
                   "The real destination is only visible after expansion.")

    if links:
        findings.append({"id": "link-count", "severity": "info", "kind": "info",
                         "label": f"{len(links)} link(s) analysed structurally",
                         "detail": "Destinations were scored from their text and the trained URL "
                                   "model; no linked page was downloaded by the email scan.",
                         "evidence": ""})

    # -- wording ----------------------------------------------------------
    persuasion = {}
    for category, phrases in PERSUASION_PATTERNS.items():
        hits = [p for p in phrases if p in body_blob]
        if hits:
            persuasion[category] = hits[:6]
    for category, hits in persuasion.items():
        key = "persuasion-" + category
        record(key, "medium" if category in ("urgency", "threat", "credential", "payment") else "low",
               f"{category.capitalize()} language ({len(hits)} phrase(s))",
               "Matched: " + ", ".join(f'"{h}"' for h in hits))

    pressure = [c for c in persuasion if c in ("urgency", "threat", "credential", "payment")]
    if len(pressure) >= 2:
        record("persuasion-combined", "medium",
               f"{len(pressure)} pressure categories stacked in one message",
               "Categories present: " + ", ".join(sorted(pressure)) + ". Individually these words "
               "appear in ordinary mail; layered together they are the standard lure construction.")

    redirect_hits = [p for p in PAYMENT_REDIRECT_PHRASES if p in body_blob]
    billing_hits = [p for p in BILLING_PHRASES if p in body_blob]
    if redirect_hits and billing_hits:
        record("payment-redirection", "high",
               "Billing request paired with changed payment destination",
               "Redirect wording (" + ", ".join(f'"{h}"' for h in redirect_hits[:3]) + ") appears "
               "with billing wording (" + ", ".join(f'"{h}"' for h in billing_hits[:3]) + "). "
               "Confirm any change of bank details through a channel the sender does not control.")

    # -- attachments ------------------------------------------------------
    risky_attachments = []
    for attachment in message["attachments"]:
        name = attachment["filename"]
        extension = ("." + name.rsplit(".", 1)[1].lower()) if "." in name else ""
        if extension in DANGEROUS_EXTENSIONS:
            risky_attachments.append((name, "executable or script payload"))
        elif extension in MACRO_OFFICE_EXTENSIONS:
            risky_attachments.append((name, "macro-enabled Office document"))
        elif re.search(r"\.(pdf|jpg|jpeg|png|docx?|xlsx?|txt)\.[a-z0-9]{2,5}$", name, re.IGNORECASE):
            risky_attachments.append((name, "double extension"))
    for name, why in risky_attachments:
        if "double extension" in why:
            record("double-extension", "critical", f"Attachment '{name}' hides its real type",
                   f"Named like a document but ends in a {name.rsplit('.', 1)[-1]} extension: {why}.")
        elif "macro" in why:
            record("macro-office-attachment", "high", f"Macro-enabled document '{name}'",
                   "Content: " + why + ". The file was not opened; the risk is its declared type.")
        else:
            record("dangerous-attachment", "critical", f"Executable attachment '{name}'",
                   "Declared type " + str(next(a["content_type"] for a in message["attachments"]
                                               if a["filename"] == name)) + f" - {why}. "
                   "This scanner never opens attachments.")
    def _ext(name):
        return ("." + name.rsplit(".", 1)[1].lower()) if "." in name else ""

    archives = [a for a in message["attachments"] if _ext(a["filename"]) in ARCHIVE_EXTENSIONS]
    if archives:
        findings.append({"id": "archive-attachment", "severity": "low", "kind": "info",
                         "label": f"{len(archives)} archive attachment(s)",
                         "detail": "Names: " + ", ".join(a["filename"] for a in archives[:5]) +
                                   ". Nothing inside was unpacked, so whatever it holds is "
                                   "unknown to this report rather than cleared by it.",
                         "evidence": ""})
        reasoning.append("o Archive attachment present (contents not inspected)")
    for attachment in archives:
        if attachment.get("zip_encrypted"):
            record("encrypted-archive", "medium",
                   f"Password-protected archive '{attachment['filename']}'",
                   f"{attachment['size_bytes']} bytes with the ZIP encryption flag set. "
                   "Password-protecting an archive is a documented way to hide its contents "
                   "from mail scanning; the password normally arrives in the message body.")

    claim_hits = [p for p in ATTACHMENT_CLAIM_PHRASES if p in body_blob]
    if claim_hits and not message["attachments"]:
        record("attachment-claim-mismatch", "medium",
               "Message refers to a file it does not carry",
               "Wording such as \"" + claim_hits[0] + "\" promises a document, but this copy has "
               "no attachment part. Either the send is broken or the file is meant to arrive in a "
               "later message, which is how payload lures are staged.")

    password_hits = [p for p in ARCHIVE_PASSWORD_PHRASES if p in body_blob]
    if password_hits and archives:
        record("password-in-body", "medium",
               "Archive password supplied in the message itself",
               "\"" + password_hits[0] + "\" appears alongside an archive. Writing the unlock "
               "code in the mail that carries a locked archive is the standard way to deliver "
               "content a scanning gateway cannot open.")

    # A payload name in the body text is worth reporting even when this copy
    # carries no matching attachment part: it is what the lure prepares the
    # reader to expect, and mail clients delivering the real file later are a
    # known two-stage pattern.
    risky_suffixes = "|".join(sorted({
        e[1:] for e in (DANGEROUS_EXTENSIONS | MACRO_OFFICE_EXTENSIONS) - TEXT_SCAN_EXCLUDED_EXTENSIONS}))
    referenced = list(dict.fromkeys(re.findall(
        r"[\w][\w_-]{1,60}\.(?:%s)" % risky_suffixes, body_blob)))[:5]
    for name in referenced:
        extension = "." + name.rsplit(".", 1)[1]
        if extension in MACRO_OFFICE_EXTENSIONS:
            record("macro-office-attachment", "high", f"Message text steers toward '{name}'",
                   "The body names a macro-enabled Office document"
                   + ("" if message["attachments"] else ", and this copy carries no attachment at all")
                   + ". The file was not opened; the observation is the requested action.")
        else:
            record("dangerous-attachment", "critical", f"Message text steers toward '{name}'",
                   "The body names an executable or script by extension, which is the payload "
                   "type most mail filters and users are trained to accept from a known sender. "
                   "This scanner never opens attachments.")

    if message["attachments"] and not risky_attachments and not referenced and not archives:
        findings.append({"id": "attachments-clean", "severity": "info", "kind": "assurance",
                         "label": f"{len(message['attachments'])} attachment(s) of ordinary type",
                         "detail": "Names: " + ", ".join(a["filename"] for a in
                                                         message["attachments"][:MAX_ATTACHMENTS_LISTED]) +
                                   ". Metadata only - contents were not opened.",
                         "evidence": ""})
        reasoning.append(f"o {len(message['attachments'])} attachment(s), none of a dangerous type")

    # -- structural extras -------------------------------------------------
    hidden = re.findall(r'display\s*:\s*none[^>]*>([^<]{20,400})', message["body_html"] or "",
                        re.IGNORECASE)
    hidden += re.findall(r'font-size\s*:\s*(?:[0-5]px|1pt)[^>]*>([^<]{20,400})',
                         message["body_html"] or "", re.IGNORECASE)
    if hidden:
        record("hidden-text", "medium", "HTML body contains hidden text",
               "Invisible blocks are used to slip filter-evading wording into a message. "
               f"Example (truncated): {html.unescape(hidden[0])[:180]}")

    if not message["body_text"].strip() and message["body_html"]:
        record("no-text-part", "low", "Message has no plain-text alternative",
               "HTML-only messages hide the URL until it is rendered, so the text fallback that "
               "would let a reader check a destination is missing.")

    if _root(sender_domain) in FREE_MAIL_DOMAINS:
        record("free-mail-sender", "low", f"Sent from a free mailbox ({_root(sender_domain)})",
               "Common for ordinary people too; weighted lightly and only ever as one signal.")

    campaign = re.search(r"[?&](?:utm_campaign|campaign_id|cid|click_id|mid)=([^&\s]{4,64})",
                         " ".join(l["href"] for l in links))
    if campaign:
        record("external-campaign-id", "low", "Links carry a campaign identifier",
               f"'{campaign.group(1)}' suggests a tracked, bulk send. Bulk delivery is normal for "
               "marketing and for spam alike.")

    # -- the fraudulent request --------------------------------------------
    ask_hits = [p for p in PAYLOAD_ASK_PHRASES if p in body_blob]
    # Clause by clause, not across the whole body: the same two words can be an
    # instruction or a warning, and only the clause says which. A service
    # writing "we will never ask for your password by email" uses the scam's own
    # vocabulary to tell you to ignore it, and that must score nothing.
    for clause in CLAUSE_SPLIT_RE.split(body_blob):
        asked = SECRET_REQUEST_RE.search(clause)
        if asked and not NEGATION_RE.search(clause):
            ask_hits.append(asked.group(0))
    if ask_hits:
        record("payload-ask", "high",
               "Message requests the exact thing a scam exists to obtain",
               "Requested: " + ", ".join(f'"{h}"' for h in ask_hits[:4]) + ". Gift cards, wire "
               "transfers, raw OTPs and passwords are never a legitimate ask by email - real "
               "services route all of these through their own authenticated site.")

    # -- corroborated combinations -----------------------------------------
    # Each pairs a fact from one evidence family with a fact from another.
    # Neither half alone is decisive; together they are the shape of a known
    # attack, so the combination is scored as its own signal.
    kit_infrastructure = bool({"sender-suspicious-tld", "link-suspicious-tld",
                               "shortened-link"} & seen_ids)
    if "ip-link" in seen_ids and "persuasion-credential" in seen_ids:
        record("bare-ip-credential", "high",
               "Credential request served from a bare IP address",
               "A sign-in page with no domain name has no certificate subject, no registrant and "
               "no brand to verify against - it is disposable kit hosting.")
    if "auth-fail" in seen_ids and kit_infrastructure:
        record("auth-fail-kit-domain", "high",
               "Failing authentication paired with campaign-grade infrastructure",
               "The receiving server recorded a hard authentication failure, and the sending or "
               "linked domain sits on a suffix or shortener that kits rotate through.")
    if "anchor-mismatch" in seen_ids and claimed_brands:
        record("brand-anchor-deception", "high",
               "Link text names " + ", ".join(claimed_brands[:3]) + " while the target differs",
               "The visible label claims an organisation the destination does not belong to. That "
               "is deliberate deception, not a carelessly written link.")
    if ("payload-ask" in seen_ids
            and {"persuasion-urgency", "persuasion-authority"} & seen_ids
            and ({"free-mail-sender", "display-name-spoof"} & seen_ids or not links)):
        record("bec-pattern", "critical",
               "Business-email-compromise shape: pressurised payment ask, unverifiable sender",
               "An out-of-band payment or code request wrapped in urgency or authority, from a "
               "sender whose identity the message does not establish, with no link to a real "
               "service page. Confirm through a channel the sender does not control.")

    # -- the content classifier --------------------------------------------
    # Hybrid, not averaged. The rule layer states verifiable facts about this
    # message; the classifier states how the writing reads. Those are different
    # kinds of evidence, so the model is admitted as its own evidence family at
    # a capped weight, and left out of the corroboration bonus - a style signal
    # must never vouch for itself.
    body_plain = message["body_text"] or re.sub(r"<[^>]+>", " ", message["body_html"])
    content = email_ml.score_message(message["subject"], body_plain)

    # The rule evidence, folded up before the model speaks, so the model can be
    # asked a question about it instead of blended into it.
    rule_families = _accumulate(scored)

    # A style signal may corroborate concrete evidence; it may not stand in for
    # it. Requiring one substantive family that is not persuasion vocabulary is
    # what stops "this email mentions a password" from becoming a verdict via a
    # model that reads the same wording the rules already read. A message whose
    # only evidence is tone carries, by the brief's own instruction, no evidence.
    has_hard_evidence = any(v >= FAMILY_FLOOR for fam, v in rule_families.items()
                            if fam not in ("wording", "content"))

    # SPF and DMARC are the two header verdicts that speak about the From
    # domain: SPF because it is checked against it, DMARC because it requires
    # alignment with it. DKIM pass alone does not qualify - a message can be
    # validly signed by a third-party sender and still be forged in the address
    # the reader sees. Authentication is only read from this copy, never looked
    # up.
    auth_verified = auth["header_present"] and (
        auth["results"].get("spf") == "pass" or auth["results"].get("dmarc") == "pass")

    if content.get("available"):
        prob = content["risk_prob"]
        if auth_verified:
            # Setting the model aside is not the same as hiding it. The
            # finding stays in the report with the probability it produced, so
            # a reader can disagree with the judgement call.
            findings.append({"id": "content-model-set-aside", "severity": "info",
                             "kind": "assurance",
                             "label": f"Writing style scored {round(prob * 100)}% phishing-like "
                                      "and was set aside",
                             "detail": "The content classifier is trained on lure text and reads "
                                       "phishing-like wording in ordinary marketing and transactional "
                                       "mail; its measured false-positive rate on realistic "
                                       "correspondence is in model/email_metrics.json. This copy "
                                       "carries a passing SPF or DMARC result for the From domain, "
                                       "which is a stronger claim about who sent it than a style "
                                       "model can support, so no points were added. Every sender, "
                                       "link and attachment finding above is still scored normally: "
                                       "an attacker's own domain passes SPF for itself, and this "
                                       "gate only silences a style signal.",
                             "evidence": ""})
            reasoning.append(f"o Text-style model: {round(prob * 100)}% phishing-like, not scored "
                             "(sender authenticated in this copy)")
        elif not has_hard_evidence:
            findings.append({"id": "content-model-unscored", "severity": "info", "kind": "info",
                             "label": f"Writing style scored {round(prob * 100)}% phishing-like, "
                                      "with no independent evidence to support it",
                             "detail": "Nothing beyond persuasion vocabulary was found - no "
                                       "lookalike sender, no suspicious link, no attachment, no "
                                       "authentication failure, no request for a secret. Scoring "
                                       "the model here would count the same wording twice, once as "
                                       "phrases and once as style, so it contributed nothing. "
                                       "Phishing-sounding wording alone is not a verdict.",
                             "evidence": ""})
            reasoning.append(f"o Text-style model: {round(prob * 100)}% phishing-like, not scored "
                             "(no independent evidence family to corroborate)")
        else:
            points = (round(CONTENT_MAX * (prob - CONTENT_PROB_FLOOR)
                            / (1.0 - CONTENT_PROB_FLOOR))
                      if prob > CONTENT_PROB_FLOOR else 0)
            if points:
                record("content-model-risk", "medium" if prob < 0.8 else "high",
                       f"Message text resembles known phishing copy ({round(prob * 100)}%)",
                       "A trained classifier scored the subject and body alone, with no sender, "
                       "authentication or link information available to it, so read it as a style "
                       "signal corroborating the findings above, not as evidence about who wrote "
                       "the message. Its measured accuracy on realistic mail is in "
                       "model/email_metrics.json, and the cap here is why it cannot reach the "
                       "phishing band unaided.",
                       weight=points)
            else:
                # Unscored, but still listed - hiding the model's opinion only
                # when it disagrees would be the dishonest version of the report.
                findings.append({"id": "content-model-neutral", "severity": "info", "kind": "info",
                                 "label": f"Writing style reads as "
                                          f"{'slightly' if prob > 0.5 else 'no more than'} "
                                          f"phishing-like ({round(prob * 100)}%)",
                                 "detail": "No points in either direction. The classifier is "
                                           "accurate enough to raise doubt, not accurate enough to "
                                           "clear a message, so a low score here is not evidence of "
                                           "innocence.",
                                 "evidence": ""})

    family_scores = _accumulate(scored)
    base = sum(family_scores.values())
    # "content" is excluded from the agreement count. The bonus exists because
    # unrelated evidence lines corroborate each other; the classifier reads the
    # same wording several rules already read, so counting it as an independent
    # witness would inflate exactly the messages where the rules already found
    # persuasion vocabulary.
    agreeing = [f for f, v in family_scores.items()
                if v >= FAMILY_FLOOR and f != "content"]
    bonus = CORROBORATION_BONUS * (len(agreeing) - 1) if len(agreeing) >= 2 else 0
    score = int(round(min(base + bonus, 100)))

    reasoning.append("o Evidence families, weighted: " + (
        ", ".join(f"{f} {v}" for f, v in sorted(family_scores.items(), key=lambda kv: -kv[1]))
        or "none observed"))
    if bonus:
        reasoning.append(f"- {len(agreeing)} independent evidence families agree "
                         f"(+{bonus} corroboration)")

    # -- classification -----------------------------------------------------
    # 'Unknown' answers the question "could this be read at all?", not "was
    # anything incriminating found?". Tying it to the absence of indicators
    # would call a plain one-line personal email suspicious-by-default, which
    # is exactly the false-positive shape the scorer must avoid. An empty or
    # unparseable body, though, genuinely supports no verdict either way.
    readable = len(re.sub(r"\s+", "", message["body_text"]
                          + re.sub(r"<[^>]+>", " ", message["body_html"]))) >= 40
    if score >= PHISHING_AT:
        classification = "Phishing"
    elif score >= SUSPICIOUS_AT:
        classification = "Suspicious"
    elif not readable:
        classification = "Unknown"
        reasoning.append("o Body carried too little readable text to support a verdict "
                         "(classified Unknown rather than guessing)")
    else:
        classification = "Legitimate"

    # Assurances are additive context, not score discounts: an email that
    # passes SPF can still be a phishing email, and subtracting points would
    # imply the opposite.
    for assurance in [f for f in findings if f["kind"] == "assurance"]:
        if assurance["id"] == "sender-exact-brand" and auth["results"].get("spf") == "pass":
            assurance["detail"] += " SPF also passed on this copy."

    highlighted = _highlight(message, persuasion)

    explanation = assemble(
        subject=message["subject"], subject_kind="email",
        classification=classification, risk_score=score,
        severity=severity_for_email(score),
        confidence=_confidence(auth, links, message, persuasion),
        findings=findings,
        caveats=[
            "Attachment contents were not opened, unpacked or scanned; they are described from "
            "their metadata only.",
            "No link destination was fetched, so link verdicts are structural. Use the website "
            "scanner on a link to have its page inspected.",
            "Authentication verdicts are copied from this message's own headers; if a header is "
            "absent, no claim is made about it.",
        ],
        coverage=["Header identity and reply routing", "Authentication-Results as reported",
                  f"{len(links)} link(s) scored by the URL classifier + rules",
                  "Persuasion vocabulary", "Attachment metadata", "Hidden HTML text"]
                 + (["Trained text-style classifier on subject + body"]
                    if content.get("available") else []),
    )

    return {
        "report_type": "Email Phishing Report",
        "summary": {
            "subject": message["subject"],
            "from": message["from"],
            "sender_domain": sender_domain,
            "classification": classification,
            "risk_score": score,
            "severity": severity_for_email(score),
            "confidence": explanation["confidence"],
            "links_found": len(links),
            "attachments": len(message["attachments"]),
        },
        "reasoning": reasoning,
        "details": {
            "sender": {"from": message["from"], "display_name": sender_name, "address": sender_addr,
                       "domain": sender_domain, "root": sender_root,
                       "reply_to": message["reply_to"], "return_path": message["return_path"],
                       "message_id": message["message_id"], "date": message["date"],
                       "received_hops": message["received_count"]},
            "authentication": auth,
            "links": scored_links,
            "attachments": message["attachments"][:MAX_ATTACHMENTS_LISTED],
            "persuasion": persuasion,
            "risk_breakdown": {"families": family_scores,
                               "base": round(base, 1),
                               "corroboration_bonus": bonus,
                               "agreeing_families": agreeing},
            # Kept out of the families table so the report can show what the
            # model thought even in the cases where it was not allowed to
            # contribute - a set-aside verdict is still a verdict.
            "content_model": content,
            "body_preview": (message["body_text"] or
                             re.sub(r"<[^>]+>", " ", message["body_html"]))[:1500],
            "highlighted_body": highlighted,
        },
        "explanation": explanation,
    }


def severity_for_email(score: int) -> str:
    """Threat tier for an email verdict.

    Deliberately aligned with PHISHING_AT / SUSPICIOUS_AT rather than with the
    website scanner's tiers, because the two scores are built on different
    scales. A message must never read "Phishing" while also reading "Medium".
    """
    if score >= 85:
        return "Critical"
    if score >= PHISHING_AT:
        return "High"
    if score >= SUSPICIOUS_AT:
        return "Medium"
    return "Low"


def _confidence(auth: dict, links: list, message: dict, persuasion: dict) -> float:
    """How much the evidence available for this message agrees, 0-100.

    Capped by how much was actually inspectable: a message with no
    authentication header and no links gives a thin basis, and reporting 95%
    confidence on that would be a lie about the evidence, not about the site.
    """
    base = 42.0
    if auth["header_present"]:
        base += 20.0
    if links:
        base += 12.0
    if message["attachments"]:
        base += 6.0
    if message["body_text"] or message["body_html"]:
        base += 10.0
    if persuasion:
        base += 6.0
    return round(min(base, 95.0), 1)


def _highlight(message: dict, persuasion: dict) -> str:
    """Plain-text body with matched lure phrases wrapped in <mark>.

    The text is escaped before any markup is inserted, so nothing from the
    message can inject HTML into the page. Rendering this with |safe is
    therefore acceptable; rendering the raw body would not be.
    """
    body = html.escape((message["body_text"] or
                        re.sub(r"<[^>]+>", " ", message["body_html"]))[:20000])
    phrases = sorted({p for hits in persuasion.values() for p in hits}, key=len, reverse=True)
    for phrase in phrases:
        pattern = re.compile(re.escape(html.escape(phrase)), re.IGNORECASE)
        body = pattern.sub(lambda m: f"<mark>{m.group(0)}</mark>", body, count=3)
    return body
