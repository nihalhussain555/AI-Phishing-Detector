"""Email *content* features: what a message says, not who signed it.

Scope is deliberately narrow, and the reason is a hard constraint from the
only sizeable public labelled corpus available (see model/train_email_model.py):
it carries body text alone. No From header, no Authentication-Results, no
attachment parts. A model trained on sender or SPF features it has never seen
would score well on paper and be meaningless in production, so none are used
here.

Everything the classifier sees is computable from the message text alone:

* lexical shape   - length, capitalisation, digit and punctuation density
* link structure  - count, hosts, shorteners, IP literals, anchor vs target
* lure vocabulary - reused from utils.email_lexicon so the trained model
                    and the rule layer cannot disagree about what "urgency"
                    means
* the ask itself  - gift cards, wires, raw OTPs, prize claims

Sender identity, authentication results and attachment metadata stay in the
rule layer, which is where the evidence for them actually exists.
"""

import math
import re
from collections import Counter
from urllib.parse import unquote, urlparse

from utils.email_lexicon import (
    DANGEROUS_EXTENSIONS,
    PAYLOAD_ASK_PHRASES,
    PERSUASION_PATTERNS,
    URL_IN_TEXT,
)
from utils.feature_extractor import (
    COMMON_BRANDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    _shannon_entropy,
)

ANCHOR_RE = re.compile(
    r"""<a\b[^>]*?href\s*=\s*["']([^"'<>]+)["'][^>]*>(.*?)</a>""",
    re.IGNORECASE | re.DOTALL)


def normalise_text(text: str) -> str:
    """Fold the training corpus's tokenizer spacing away.

    Defined here rather than in the training script because it is part of the
    model, not part of the experiment: model/train_email_model.py fits on
    normalised text, so inference must apply the identical function or the
    classifier reads a preprocessing difference instead of the message.
    """
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    t = re.sub(r"\s+([.,;:!?])", r"\1", t)
    t = re.sub(r"\*\s*", " ", t)
    return t.strip()

#: Greetings that a real correspondent writes to a person they know, versus
#: the ones a template writes to a list. Phishing mail opens by addressing no
#: one in particular.
GENERIC_GREETINGS = [
    "dear customer", "dear sir", "dear madam", "dear user", "valued customer",
    "dear client", "dear member", "dear account holder", "dear winner",
    "attention account owner", "hello user",
]

#: The call-to-action vocabulary of a lure, kept separate from PERSUASION_*
#: because pressure words appear in legitimate mail far more often than these
#: do - nobody asks you to "click here to confirm" in a normal work thread.
ACTION_BAIT = [
    "click here", "click the link below", "click the link", "access your account",
    "log in to verify", "sign in to verify", "confirm your account",
    "validate your account", "unlock your account", "reactivate your account",
    "view account details", "secure your account now", "verify now",
]

SPAM_TOKENS = [
    "unsubscribe", "opt out", "remove yourself", "marketing preference",
    "you are receiving this", "bulk email", "act now", "free gift",
]

MONEY_RE = re.compile(r"(?:[$£€¥]|usd|eur)\s?\d", re.IGNORECASE)
DIGIT_RUN_RE = re.compile(r"\d{5,}")
NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")

EMAIL_FEATURE_NAMES = [
    "text_length", "word_count", "avg_word_length", "max_word_length",
    "upper_ratio", "allcaps_word_count", "exclamation_count", "question_count",
    "digit_ratio", "money_token_count", "big_number_count",
    "url_count", "url_distinct_hosts", "url_ip_count", "url_shortener_count",
    "url_http_only_count", "url_suspicious_tld_count", "url_avg_length",
    "url_brand_not_domain", "url_punycode_count", "url_hyphen_host_count",
    "url_deep_subdomain_count", "url_www_root_count", "url_char_ratio",
    "anchor_count", "anchor_mismatch_count", "html_tag_count", "looks_like_html",
    "lure_urgency", "lure_threat", "lure_authority", "lure_credential",
    "lure_payment", "lure_prize", "payload_ask_count", "generic_greeting",
    "action_bait_count", "spam_token_count", "non_ascii_count",
    "dangerous_filename_count", "char_entropy", "rare_word_ratio", "text_entropy",
]


def _root(host: str) -> str:
    parts = (host or "").lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "").lower()


def _collect_urls(text: str):
    """Every web-looking URL in the message, HTML anchors and bare text alike.

    Anchor text travels with its target so the mismatch feature can be
    computed the same way the rule layer computes it.
    """
    found, seen = [], set()

    for href, anchor in ANCHOR_RE.findall(text or ""):
        anchor_text = re.sub(r"<[^>]+>", " ", anchor or "")
        anchor_text = re.sub(r"\s+", " ", anchor_text).strip()
        found.append((unquote(href).strip(), anchor_text))
        seen.add(href.strip().lower())

    for raw in URL_IN_TEXT.findall(text or ""):
        clean = raw.rstrip(".,);]}'\"").lower()
        if clean not in seen:
            seen.add(clean)
            found.append((clean, ""))
    return found


def _host_features(urls) -> dict:
    """Aggregate the link structure of a message into scalar counts."""
    hosts, parsed = set(), []
    for href, anchor in urls:
        target = href if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", href) else "http://" + href
        try:
            parts = urlparse(target)
        except ValueError:
            continue
        host = (parts.hostname or "").lower()
        parsed.append((href, anchor, host, parts))
        if host:
            hosts.add(host)

    ip_count = shortener = http_only = sus_tld = punycode = hyphen = deep = 0
    brand_not_domain = url_len = root_label = 0
    for href, anchor, host, parts in parsed:
        labels = [l for l in host.split(".") if l]
        if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host):
            ip_count += 1
        if host in URL_SHORTENERS:
            shortener += 1
        if parts.scheme == "http":
            http_only += 1
        if labels and labels[-1] in SUSPICIOUS_TLDS:
            sus_tld += 1
        if "xn--" in host:
            punycode += 1
        if any("-" in l for l in labels):
            hyphen += 1
        if len(labels) > 3:
            deep += 1
        if len(labels) >= 2 and labels[0] == "www" and len(labels) == 2:
            root_label += 1
        # A watched brand that is not the registrable domain is impersonation
        # dressing, whether it sits in a subdomain or the path.
        registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
        low = href.lower()
        if any(b in low and b != registrable.split(".")[0] for b in COMMON_BRANDS):
            brand_not_domain += 1
        url_len += len(href)

    n = max(len(parsed), 1)
    return {
        "url_distinct_hosts": len(hosts),
        "url_ip_count": ip_count,
        "url_shortener_count": shortener,
        "url_http_only_count": http_only,
        "url_suspicious_tld_count": sus_tld,
        "url_punycode_count": punycode,
        "url_hyphen_host_count": hyphen,
        "url_deep_subdomain_count": deep,
        "url_www_root_count": root_label,
        "url_brand_not_domain": brand_not_domain,
        "url_avg_length": round(url_len / n, 1),
    }


def _anchor_mismatches(urls) -> int:
    """Links whose visible text names a different organisation than the target.

    This is the single most diagnostic content feature available without
    headers: a normal sender has no reason to label a link with a domain they
    are not pointing at.
    """
    bad = 0
    for _href, anchor, parts in _parsed(urls):
        if not anchor:
            continue
        match = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})", anchor, re.IGNORECASE)
        shown = match.group(1).lower() if match else ""
        target = (parts.hostname or "").lower()
        if shown and target and _root(shown) != _root(target):
            bad += 1
    return bad


def _parsed(urls):
    out = []
    for href, anchor in urls:
        target = href if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", href) else "http://" + href
        try:
            out.append((href, anchor, urlparse(target)))
        except ValueError:
            continue
    return out


def _dangerous_filename_count(text: str) -> int:
    """Payload filenames named in the body, even with no attachment part.

    Two-stage campaigns announce the file first; the name in the text is the
    observable half.
    """
    suffixes = "|".join(sorted({e[1:] for e in DANGEROUS_EXTENSIONS if e not in (".com", ".sh")}))
    return len(re.findall(r"[\w][\w_-]{1,60}\.(?:%s)" % suffixes, text.lower()))


def _rare_word_ratio(words) -> float:
    """Share of tokens that are not ordinary lowercase English-ish words.

    A crude but header-free signal: machine-spun and machine-translated lure
    text leans on odd capitalisation, embedded digits and run-together tokens
    far more than a human-written message does.
    """
    if not words:
        return 0.0
    odd = sum(1 for w in words
              if not w.isalpha() and len(w) > 3
              and (any(c.isdigit() for c in w) or w != w.lower()))
    return round(odd / len(words), 4)


def extract_email_features(text: str) -> list:
    """Return the feature vector in EMAIL_FEATURE_NAMES order."""
    raw = text or ""
    lower = raw.lower()
    plain = re.sub(r"<[^>]+>", " ", raw)
    words = re.findall(r"[A-Za-z][A-Za-z'-]{1,}", plain)
    tokens = plain.split()

    urls = _collect_urls(raw)
    host_feats = _host_features(urls)

    lure_counts = {}
    for category, phrases in PERSUASION_PATTERNS.items():
        lure_counts[category] = sum(1 for p in phrases if p in lower)

    caps_words = [w for w in tokens if len(w) > 2 and w.isupper() and any(c.isalpha() for c in w)]
    url_chars = sum(len(h) for h, _ in urls)

    feats = {
        "text_length": len(raw),
        "word_count": len(words),
        "avg_word_length": round(sum(len(w) for w in words) / len(words), 3) if words else 0.0,
        "max_word_length": max((len(w) for w in tokens), default=0),
        "upper_ratio": round(sum(c.isupper() for c in plain) / max(len(plain), 1), 4),
        "allcaps_word_count": len(caps_words),
        "exclamation_count": raw.count("!"),
        "question_count": raw.count("?"),
        "digit_ratio": round(sum(c.isdigit() for c in plain) / max(len(plain), 1), 4),
        "money_token_count": len(MONEY_RE.findall(plain)),
        "big_number_count": len(DIGIT_RUN_RE.findall(plain)),
        "url_count": len(urls),
        "anchor_count": len(ANCHOR_RE.findall(raw)),
        "anchor_mismatch_count": _anchor_mismatches(urls),
        "html_tag_count": len(re.findall(r"<[a-zA-Z][^>]{0,200}>", raw)),
        "looks_like_html": 1 if re.search(r"<\s*(html|body|div|table|p|a)\b", raw, re.IGNORECASE) else 0,
        "url_char_ratio": round(url_chars / max(len(plain), 1), 4),
        "lure_urgency": lure_counts.get("urgency", 0),
        "lure_threat": lure_counts.get("threat", 0),
        "lure_authority": lure_counts.get("authority", 0),
        "lure_credential": lure_counts.get("credential", 0),
        "lure_payment": lure_counts.get("payment", 0),
        "lure_prize": lure_counts.get("prize", 0),
        "payload_ask_count": sum(1 for p in PAYLOAD_ASK_PHRASES if p in lower),
        "generic_greeting": sum(1 for g in GENERIC_GREETINGS if g in lower),
        "action_bait_count": sum(1 for a in ACTION_BAIT if a in lower),
        "spam_token_count": sum(1 for s in SPAM_TOKENS if s in lower),
        "non_ascii_count": len(NON_ASCII_RE.findall(plain)),
        "dangerous_filename_count": _dangerous_filename_count(plain),
        "char_entropy": round(_shannon_entropy(lower), 3),
        "rare_word_ratio": _rare_word_ratio(tokens),
        "text_entropy": round(math.log(max(len(plain), 2)), 3),
    }
    feats.update(host_feats)
    return [feats[name] for name in EMAIL_FEATURE_NAMES]


def feature_dict(text: str) -> dict:
    """The same vector as a mapping, for explanations and debugging."""
    return dict(zip(EMAIL_FEATURE_NAMES, extract_email_features(text)))
