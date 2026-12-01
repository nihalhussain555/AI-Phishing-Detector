"""URL feature extraction for phishing detection.

Every feature here is computed purely from the URL string itself - no
network calls, no WHOIS lookups, no third-party APIs. That matters for two
reasons:
  1. It works even when the site is unreachable (down, DNS failure, etc.)
  2. It stays fast and light enough to run comfortably on Render's free tier.

IMPORTANT: this exact function is used both to build the training data
(model/train_model.py) and to score URLs at inference time
(services/phishing_ml.py). Keep FEATURE_NAMES and extract_features() in
sync - changing one without retraining the model will silently break
predictions.
"""

import re
import math
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "loan",
    "download", "review", "country", "stream", "gdn", "mom", "party",
    "trade", "date", "faith", "science", "accountant", "bid", "win",
    "cricket", "racing", "men",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "shorte.st", "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at",
    "tiny.cc", "lnkd.in", "s.id", "v.gd",
}

# A short list of frequently-impersonated brands. If one of these words
# appears in the URL but NOT as the actual registrable domain, it's a
# classic phishing pattern (e.g. "paypal-secure-login.tk" or
# "appleid.com.verify-account.xyz").
COMMON_BRANDS = {
    "paypal", "apple", "google", "microsoft", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "bank", "chase", "wellsfargo", "citibank",
    "americanexpress", "ebay", "irs", "outlook", "office365", "dropbox",
    "linkedin", "twitter", "coinbase", "binance", "bankofamerica", "hsbc",
    "adobe", "yahoo", "steam", "spotify",
}

PHISH_HINT_WORDS = {
    "login", "signin", "verify", "update", "secure", "account", "confirm",
    "banking", "webscr", "password", "credential", "suspend", "unlock",
    "reactivate", "billing", "invoice", "security", "alert", "urgent",
}

# Character substitutions phishing domains actually use to imitate a brand
# without matching it literally: 0 for o, 1 for l, vv for w, rn for m.
# Deliberately narrow. Mapping i->l or cl->d, for instance, would rewrite
# real brand names too ("microsoft" -> "mlcrosoft"), which would destroy the
# exact-match signal rather than sharpen it.
CONFUSABLES = {
    "0": "o", "1": "l", "$": "s", "@": "a", "5": "s", "vv": "w", "rn": "m",
}

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length",
    "has_ip", "nb_dots", "nb_hyphens", "nb_at", "nb_qm", "nb_and", "nb_eq",
    "nb_underscore", "nb_percent", "nb_slash", "nb_www", "nb_com",
    "https_token_in_path", "ratio_digits_url", "ratio_digits_host",
    "punycode", "has_port", "nb_subdomains", "abnormal_subdomain",
    "prefix_suffix", "is_shortened", "suspicious_tld", "nb_hyphens_host",
    "longest_word_length", "avg_word_length", "char_repeat",
    "domain_entropy", "tld_in_subdomain", "brand_in_url_not_domain",
    "phish_hint_count", "is_https", "digit_letter_ratio", "nb_words",
    # Typosquatting / lookalike signals. Added as a block after the original
    # 36 so the stored model's feature order stays readable.
    "brand_levenshtein_distance", "is_typosquat", "brand_in_subdomain",
    "brand_in_path_only", "confusable_in_domain", "non_ascii_host",
    "longest_subdomain_label", "brand_hyphen_wrapped", "brand_substring_host",
]


def _levenshtein(a: str, b: str) -> int:
    """Edit distance between two short strings, capped at 4.

    Callers only ever ask "is this label within a couple of edits of a
    brand?", so the row minimum is checked each pass and anything further
    than 4 comes back as 4. Keeps this cheap enough to run per URL on
    Render's free tier.
    """
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 3:
        return 4
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        if min(cur) > 3:
            return 4
        prev = cur
    return prev[lb]


def _deconfuse(s: str) -> str:
    out = s
    for src, dst in CONFUSABLES.items():
        out = out.replace(src, dst)
    return out


def _brand_distance(label: str, brands=None):
    """Closest normalised raw distance from *label* to a watched brand.

    Returns (distance, brand, exact). Comparison is on the label as typed:
    de-confusion is handled separately by _confused_brand_match so that a
    lookalike ("paypa1") and the genuine article ("paypal") do not collapse
    into the same value and throw away the distinction that matters.
    """
    if not label:
        return 1.0, None, False
    brands = brands if brands is not None else COMMON_BRANDS
    if label in brands:
        return 0.0, label, True
    best, best_brand = 1.0, None
    for brand in brands:
        d = _levenshtein(label, brand)
        if d <= 3:
            scaled = d / max(len(brand), 1)
            if scaled < best:
                best, best_brand = min(scaled, 0.999), brand
    return round(best, 4), best_brand, False


def _confused_brand_match(label: str) -> int:
    """1 when *label* is a homoglyph/digit-substitution of a watched brand.

    "paypa1" and "paypaI" normalise to "paypal" while their raw distance is
    non-zero, so this flags the lookalike without erasing exact matches.
    """
    if not label or label in COMMON_BRANDS:
        return 0
    norm = _deconfuse(label)
    return 1 if norm in COMMON_BRANDS else 0


def _first_difference(a: str, b: str):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return None


#: Whole English words that sit within the impersonation distance of a watched
#: brand and are common in legitimate senders, subdomains and paths. Found by
#: sweeping ordinary mailer vocabulary against COMMON_BRANDS: "notify" is two
#: edits from "spotify", "team" from "steam", "office" from "office365", and each
#: is the kind of label a real transactional sender uses. Edit distance cannot
#: separate those from a crafted knock-off, so the distinction is stated here
#: rather than pretended at by a threshold. Add to it when a collision shows up
#: in practice: being wrong in this direction costs a missed claim, and being
#: wrong the other way costs a legitimate email its verdict.
ORDINARY_BRAND_COLLISIONS = frozenset({
    "notify", "office", "team", "apply", "answer", "support", "market",
    "player", "planet", "studio", "gallery", "academy", "clinic", "service",
})


def is_deliberate_lookalike(token: str, brand: str, distance: float) -> bool:
    """Whether a near-match reads as engineered rather than coincidental.

    Edit distance alone over-triggers on short brands: "apply" is one edit
    from "apple", so a plain English word becomes an impersonation claim.
    Substitutions a kit actually makes put a digit or a lookalike letter in
    the middle of the name ("paypa1", "rnicrosoft", "g00gle"), which is what
    this looks for. A single differing LETTER in the final position is left
    unclaimed - that is where ordinary words collide with brands.

    Used by the explanation layer only; the trained model keeps using the
    raw distance feature, where the classifier itself learns to discount it.
    """
    if not token or not brand:
        return False
    if _confused_brand_match(token):
        return True
    if token == brand:
        return False
    if token in ORDINARY_BRAND_COLLISIONS:
        # Checked after the confusable test on purpose: a word written with a
        # digit or a homoglyph in it ("n0tify", "te4m") is no longer the word.
        return False
    position = _first_difference(token, brand)
    if position is None:
        return len(token) != len(brand)
    if distance >= 2 / max(len(brand), 1) and distance <= 0.34:
        # Two or more differences in a name this short is not a word.
        return True
    if len(token) != len(brand):
        # A dropped or doubled letter, which is the most common typosquat in
        # practice: "netflx" is "netflix" minus a vowel. The first difference
        # then lands on the shorter string's last character by arithmetic, not
        # by design, and the final-letter exemption below used to swallow it -
        # so a payment-failure lure from netflx-billing.co scored 24/Legitimate.
        # Length is what separates this from the collision the exemption exists
        # for: "apply" is one edit from "apple" and is the same length.
        return True
    differing = token[position]
    return position != len(token) - 1 or not differing.isalpha()




def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _max_char_repeat(s: str) -> int:
    if not s:
        return 0
    max_run = run = 1
    for i in range(1, len(s)):
        if s[i] == s[i - 1]:
            run += 1
            max_run = max(max_run, run)
        else:
            run = 1
    return max_run


def extract_features(url: str) -> list:
    """Returns a list of numeric features, in FEATURE_NAMES order."""
    url = (url or "").strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.netloc.split(":")[0].split("@")[-1].lower()
    path = parsed.path or ""
    full_query = url.split("?", 1)[1] if "?" in url else ""

    # Registrable-ish domain parts (avoid pulling in tldextract's public
    # suffix list here to keep this dependency-free and fast; a simple
    # split is good enough for lexical signal purposes).
    host_parts = hostname.split(".") if hostname else []
    tld = host_parts[-1] if len(host_parts) >= 2 else ""
    domain = host_parts[-2] if len(host_parts) >= 2 else (host_parts[0] if host_parts else "")
    subdomain_parts = host_parts[:-2] if len(host_parts) > 2 else []
    subdomain = ".".join(subdomain_parts)

    has_ip = 1 if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", hostname) else 0
    nb_subdomains = len(subdomain_parts)

    words = re.split(r"[/\-_.?=&%]+", url)
    words = [w for w in words if w and w not in ("http", "https")]
    word_lengths = [len(w) for w in words] or [0]

    digits_in_url = sum(c.isdigit() for c in url)
    digits_in_host = sum(c.isdigit() for c in hostname)
    letters_in_url = sum(c.isalpha() for c in url)

    brand_hit = 0
    for brand in COMMON_BRANDS:
        if brand in url.lower() and brand != domain:
            brand_hit = 1
            break

    phish_hint_count = sum(1 for w in PHISH_HINT_WORDS if w in url.lower())

    # --- Typosquatting / lookalike block ---------------------------------
    # A phishing domain usually does not contain the brand at all; it
    # *resembles* it. Checking the registrable domain and every subdomain
    # label catches both "paypal.com" (typo in the domain) and
    # "paypal.com.secure-login.xyz" (real brand buried in subdomains).
    host_labels = [label for label in hostname.split(".") if label]
    subdomain_labels = list(subdomain_parts)
    # Compare per hyphen-separated token, not per whole label. "paypal" is a
    # dead giveaway inside "paypal-secure-login", yet the full string sits
    # far more than three edits away from the brand - measuring whole labels
    # would miss the single most common lookalike layout.
    host_tokens = [t for t in re.split(r"[-.]", hostname) if t and t != "www"]
    domain_tokens = [t for t in re.split(r"-", domain) if t]
    checked_tokens = list(dict.fromkeys(domain_tokens + subdomain_labels + host_tokens))
    dist, matched_brand, exact = 1.0, None, False
    for token in checked_tokens:
        d, b, e = _brand_distance(token)
        if d < dist:
            dist, matched_brand, exact = d, b, e
    # Exact brand in the registrable domain is legitimate; an exact brand
    # only in a subdomain is the classic "domain confusion" layout.
    brand_exact_in_domain = exact and matched_brand == domain
    typosquat = 1 if (matched_brand and not exact and dist <= 0.34) else 0

    # A watched brand embedded anywhere in the host that is not the actual
    # registrable domain ("paypal-secure-login.xyz", "appleid.com.kit.tk").
    brand_substring_host = 0
    if matched_brand and not brand_exact_in_domain and matched_brand in hostname:
        brand_substring_host = 1

    brand_in_subdomain = 0
    if matched_brand and not brand_exact_in_domain and subdomain_labels:
        brand_in_subdomain = 1 if any(
            matched_brand in _deconfuse(l) or _levenshtein(l, matched_brand) <= 2
            for l in subdomain_labels) else 0

    path_query = (path + "?" + full_query).lower()
    brand_in_path_only = 0
    if matched_brand and not brand_exact_in_domain and matched_brand in path_query:
        brand_in_path_only = 1

    confusable_in_domain = 1 if any(
        _confused_brand_match(t) for t in (domain_tokens + subdomain_labels + host_tokens)) else 0
    non_ascii_host = 1 if any(ord(c) > 127 for c in hostname) else 0
    longest_subdomain_label = max((len(l) for l in subdomain_labels), default=0)

    # "paypal-verify", "secure-paypal", "paypal-login-verify": brand glued
    # to a hyphenated security word is a very common kit naming scheme.
    brand_hyphen_wrapped = 0
    if matched_brand and not brand_exact_in_domain:
        for label in subdomain_labels + host_tokens:
            if label != matched_brand and matched_brand in label and "-" in label:
                brand_hyphen_wrapped = 1
                break
        # A hyphenated host that merely starts or ends with the brand counts
        # too, since the brand token itself is what the distance matched on.
        if not brand_hyphen_wrapped and "-" in hostname and matched_brand in host_tokens:
            brand_hyphen_wrapped = 1

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "has_ip": has_ip,
        "nb_dots": url.count("."),
        "nb_hyphens": url.count("-"),
        "nb_at": url.count("@"),
        "nb_qm": url.count("?"),
        "nb_and": url.count("&"),
        "nb_eq": url.count("="),
        "nb_underscore": url.count("_"),
        "nb_percent": url.count("%"),
        "nb_slash": url.count("/"),
        "nb_www": url.lower().count("www"),
        "nb_com": url.lower().count("com"),
        "https_token_in_path": 1 if "https" in (path + full_query).lower() else 0,
        "ratio_digits_url": digits_in_url / len(url) if url else 0,
        "ratio_digits_host": digits_in_host / len(hostname) if hostname else 0,
        "punycode": 1 if hostname.startswith("xn--") or "xn--" in hostname else 0,
        "has_port": 1 if ":" in parsed.netloc and not parsed.netloc.endswith(":80") and not parsed.netloc.endswith(":443") else 0,
        "nb_subdomains": nb_subdomains,
        "abnormal_subdomain": 1 if nb_subdomains > 2 else 0,
        "prefix_suffix": 1 if "-" in domain else 0,
        "is_shortened": 1 if hostname in URL_SHORTENERS else 0,
        "suspicious_tld": 1 if tld in SUSPICIOUS_TLDS else 0,
        "nb_hyphens_host": hostname.count("-"),
        "longest_word_length": max(word_lengths),
        "avg_word_length": sum(word_lengths) / len(word_lengths),
        "char_repeat": _max_char_repeat(url),
        "domain_entropy": round(_shannon_entropy(domain), 3),
        "tld_in_subdomain": 1 if tld and tld in subdomain.split(".") else 0,
        "brand_in_url_not_domain": brand_hit,
        "phish_hint_count": phish_hint_count,
        "is_https": 1 if url.lower().startswith("https") else 0,
        "digit_letter_ratio": digits_in_url / letters_in_url if letters_in_url else 0,
        "nb_words": len(words),
        "brand_levenshtein_distance": dist,
        "is_typosquat": typosquat,
        "brand_in_subdomain": brand_in_subdomain,
        "brand_in_path_only": brand_in_path_only,
        "confusable_in_domain": confusable_in_domain,
        "non_ascii_host": non_ascii_host,
        "longest_subdomain_label": longest_subdomain_label,
        "brand_hyphen_wrapped": brand_hyphen_wrapped,
        "brand_substring_host": brand_substring_host,
    }

    return [features[name] for name in FEATURE_NAMES]