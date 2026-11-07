"""Input validation and sanitisation for user-supplied scan material.

These are boundary checks only; the SSRF guard in utils/ssrf_guard.py is
what actually decides whether an outbound fetch may happen.
"""

import re
from urllib.parse import urlparse

MAX_URL_LENGTH = 2048
MAX_TEXT_LENGTH = 20000
#: A bulk scan runs its targets one after another, each with its own outbound
#: fetches, so this is bounded by the request time budget rather than by what
#: a form could hold. scan_bulk stops early and reports what was not reached.
MAX_BULK_URLS = 10

# Control characters (incl. newlines) have no legitimate place in a URL the
# user pastes, and are how header/response splitting gets in.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


class ValidationError(ValueError):
    """Raised for bad user input. Message is safe to show to the client."""


def clean_text(value, field="input", limit=MAX_TEXT_LENGTH, multiline=False):
    if value is None:
        raise ValidationError(f"{field} is required.")
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be text.")
    text = value.replace("\r\n", "\n").replace("\r", "\n") if multiline else value
    text = _CONTROL_RE.sub("", text).strip()
    if not text:
        raise ValidationError(f"{field} cannot be empty.")
    if len(text) > limit:
        raise ValidationError(f"{field} is too long (max {limit} characters).")
    return text


def validate_url(raw, field="url", deadline=None):
    """Return a normalised, fetchable http(s) URL or raise ValidationError.

    *deadline* is passed to the scheme probe in helpers.normalize_url, which
    is itself an outbound request; a batch of URLs must not spend the whole
    request budget deciding whether to prefer https over http.
    """
    from utils.helpers import normalize_url

    text = clean_text(raw, field=field, limit=MAX_URL_LENGTH)

    # An explicit scheme must be http(s). Without this, "javascript:alert(1)"
    # or "file:///etc/passwd" would survive normalisation as a bogus host.
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):", text)
    if scheme_match and scheme_match.group(1).lower() not in ("http", "https"):
        raise ValidationError(
            f"'{scheme_match.group(1)}:' addresses cannot be scanned. Use http:// or https://.")

    # Reject embedded credentials: user:pass@host is a classic SSRF and
    # phishing trick and is never something the user actually means to scan.
    candidate = text if _SCHEME_RE.match(text) else "http://" + text
    try:
        parsed = urlparse(candidate)
        port = parsed.port  # raises ValueError for non-numeric ports
    except ValueError:
        raise ValidationError("That address has an invalid port.")

    if parsed.username or parsed.password:
        raise ValidationError("URLs containing credentials (@) are not accepted.")

    host = (parsed.hostname or "").strip()
    if not host:
        raise ValidationError("That does not look like a web address.")
    if len(host) > 253:
        raise ValidationError("Hostname is too long.")
    # A bare label with no dot ("localhost", "router") is almost always meant
    # to be an internal host; the SSRF guard would refuse it anyway, so
    # saying so here gives a clearer message than a DNS failure.
    if "." not in host and host not in ("localhost",):
        raise ValidationError("Enter a full domain name, e.g. example.com.")

    return normalize_url(text, deadline=deadline)


def validate_url_list(value, field="urls"):
    """Bulk input: accepts a list or newline/comma separated text.

    The list is capped well below what could be scanned inside one request
    (see MAX_BULK_URLS); scan_bulk additionally stops early once the wall
    clock budget is spent and reports which URLs were not attempted.
    """
    if isinstance(value, str):
        parts = [p.strip() for chunk in value.split("\n") for p in chunk.split(",")]
    elif isinstance(value, (list, tuple)):
        parts = [str(p).strip() for p in value]
    else:
        raise ValidationError(f"{field} must be a list of URLs.")

    parts = [p for p in parts if p]
    if not parts:
        raise ValidationError(f"{field} is empty.")
    if len(parts) > MAX_BULK_URLS:
        raise ValidationError(f"{field} accepts at most {MAX_BULK_URLS} URLs per request.")
    seen, unique = set(), []
    for p in parts:
        url = validate_url(p, field="url")
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique


def validate_objectid(value, field="id"):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{24}", value):
        raise ValidationError(f"Invalid {field}.")
    return value


#: Leading bytes that identify the image types the QR decoder is fed. Checked
#: before anything is parsed, so a renamed executable cannot reach OpenCV.
_IMAGE_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"BM", "BMP"),
)

def sniff_image_type(data: bytes) -> str:
    """Return the real image format, or raise. WebP needs the RIFF+WEBP pair
    because its first four bytes are a container tag, not a format tag."""
    for signature, name in _IMAGE_SIGNATURES:
        if data[:len(signature)] == signature:
            return name
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    raise ValidationError("That file is not an image this scanner can read "
                          "(PNG, JPEG, BMP or WebP expected).")


def validate_upload(file, allowed_extensions, max_bytes, field="file"):
    """Read one multipart upload into memory after checking its name, size and
    real type. Returns (bytes, display_name).

    The bytes are never written to disk and never executed: an upload either
    gets parsed as data by the analyser or is refused here.
    """
    if file is None or not getattr(file, "filename", ""):
        raise ValidationError(f"Choose a {field} to analyse.")

    # Display name only. Stripping any path and control characters keeps a
    # crafted filename like "..\\..\\windows\\system32\\x.png" harmless.
    name = str(file.filename).replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip() or "upload"
    extension = ("." + name.rsplit(".", 1)[1].lower()) if "." in name else ""
    if extension not in allowed_extensions:
        raise ValidationError(
            f"Unsupported {field} type '{extension or '(none)'}'. "
            "Allowed: " + ", ".join(sorted(allowed_extensions)) + ".")

    try:
        # One byte over the ceiling is enough to know it is too big, and it
        # avoids buffering a giant upload before rejecting it.
        data = file.read(max_bytes + 1)
    except Exception:
        raise ValidationError(f"The {field} could not be read.")
    finally:
        close = getattr(file, "close", None)
        if callable(close):
            close()

    if len(data) > max_bytes:
        raise ValidationError(f"That {field} is larger than {max_bytes // 1024} KB.")
    if not data.strip():
        raise ValidationError(f"That {field} is empty.")
    return data, name[:120]
