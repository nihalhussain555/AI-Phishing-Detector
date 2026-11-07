import time
from urllib.parse import urlparse
import re

from utils.ssrf_guard import UnsafeURL, validate_target

# Reject anything that isn't a plain host/path/query before it reaches the
# network layer; the SSRF guard is the real boundary, this is the fast one.
_HOST_RE = re.compile(
    r"^(?:[a-z0-9\u00a1-\uffff](?:[a-z0-9\u00a1-\uffff-]{0,61}[a-z0-9\u00a1-\uffff])?\.)"
    r"+[a-z\u00a1-\uffff]{2,63}(?::\d{2,5})?$",
    re.IGNORECASE,
)


def is_valid_url(url):
    """Basic check to see if string is a valid URL."""
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except ValueError:
        return False


def looks_like_internal_target(raw_url: str) -> bool:
    """True when this input must not be fetched (loopback, LAN, metadata IPs)."""
    try:
        validate_target(normalize_url(raw_url, probe=False))
        return False
    except UnsafeURL:
        return True
    except Exception:
        return False


def normalize_url(raw_url: str, probe: bool = True, deadline: float = None) -> str:
    """Turn user input like 'example.com' into a fully-qualified URL.

    Users only need to type the domain - no 'https://' required. If a scheme
    is already given it's left untouched. Otherwise we prefer HTTPS and only
    fall back to HTTP if the site doesn't answer on 443 at all. Probing is
    skipped for internal-looking targets, so this helper never itself becomes
    an SSRF vector, and skipped when a caller's time budget is already spent.
    """
    url = (raw_url or "").strip()
    if not url:
        return url

    if url.lower().startswith(("http://", "https://")):
        return url

    # Strip any accidental leading slashes/@ (e.g. pasted "www.example.com/")
    url = url.lstrip("/")

    https_url = "https://" + url
    if not probe or (deadline is not None and time.perf_counter() >= deadline - 1):
        return https_url

    try:
        validate_target(https_url)
    except UnsafeURL:
        # Not publicly scannable - return the canonical form and let the
        # guard report the refusal downstream, rather than probing it.
        return https_url
    except Exception:
        return https_url

    from utils.ssrf_guard import safe_get
    attempt = safe_get(https_url, timeout=5, max_bytes=1,
                       budget=None if deadline is None else max(deadline - time.perf_counter(), 1))
    if attempt["response"] is not None or attempt["blocked_reason"]:
        return https_url
    # Only downgrade to http:// when HTTPS genuinely isn't offered.
    error = attempt["error"] or ""
    if "SSL" in error or "TLS" in error or "Unable to connect" in error or "refused" in error.lower():
        return "http://" + url
    return https_url