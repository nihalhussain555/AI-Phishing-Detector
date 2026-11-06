"""SSRF-safe HTTP fetching.

Every outbound fetch this app makes is driven by a user-supplied URL, which
makes it a Server-Side Request Forgery target. Without these checks the
server will happily be pointed at its own network - verified before this
module existed, a scan of http://192.168.1.1/ fetched the operator's LAN
gateway and reported back its content.

Two defences, both required:

1. Address validation. Resolve the host, then refuse unless every address it
   maps to is globally routable. Covers 127/8, 10/8, 172.16/12, 192.168/16,
   169.254/16 (the cloud metadata endpoint), ::1, fc00::/7 and the reserved
   blocks.

2. DNS pinning. Validating and then letting the HTTP stack resolve the name
   again would leave a TOCTOU gap (rebinding: first lookup public, second
   lookup 169.254.169.254). So the address we validated is the address we
   connect to, by pinning resolution for the duration of the request. TLS
   verification is unaffected - the hostname is still used for SNI and
   certificate checks, only the socket destination is fixed.

Redirects are followed by hand rather than by requests' allow_redirects, so
each hop is validated on the same terms; a public site that 302s to a
loopback address is exactly as dangerous as one that starts there.
"""

import contextlib
import ipaddress
import socket
import time
from urllib.parse import urljoin, urlparse

import requests

MAX_REDIRECTS = 5
DEFAULT_TIMEOUT = 10
ALLOWED_PORTS = {80, 443, 8080, 8443}
USER_AGENT = "AI-Phishing-Detector/1.0 (+security scanner)"


class UnsafeURL(Exception):
    """Raised when a URL (or a redirect target) must not be fetched."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class UnresolvableHost(UnsafeURL):
    """The name simply does not resolve.

    Subclassed because it is not a security refusal: a dead or expired
    domain must stay reported as unreachable rather than as "blocked for
    being internal", which would be a false and confusing statement.
    """


def ip_is_public(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_public_addresses(host: str) -> list:
    """Resolve *host* and return its addresses, or raise UnsafeURL.

    Every address must be public: a name with one public and one loopback
    record (round-robin rebinding) is rejected outright.
    """
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise UnresolvableHost(f"Domain '{host}' does not resolve to any address.")
    except Exception as exc:  # pragma: no cover - resolver oddities
        raise UnresolvableHost(f"Could not resolve '{host}': {exc}")

    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise UnresolvableHost(f"Domain '{host}' does not resolve to any address.")

    blocked = [a for a in addresses if not ip_is_public(a)]
    if blocked:
        raise UnsafeURL(
            "Internal/private network addresses are not scannable "
            f"(blocked: {', '.join(blocked[:3])})."
        )
    return addresses


def validate_target(url: str) -> dict:
    """Parse and fully validate *url*. Returns details incl. pinned addresses."""
    parsed = urlparse(url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise UnsafeURL("Only http:// and https:// destinations can be scanned.")

    host = parsed.hostname
    if not host:
        raise UnsafeURL("URL has no hostname.")

    # Reject raw IPv6 like [::1] written without brackets, and empty labels.
    if host.startswith("[") or host.endswith("]"):
        host = host.strip("[]")
    if not host or ".." in host:
        raise UnsafeURL("Malformed hostname.")

    port = parsed.port
    if port is not None and port not in ALLOWED_PORTS:
        raise UnsafeURL(f"Port {port} is not scannable (allowed: 80, 443, 8080, 8443).")

    # A bare IP literal is the classic scan-the-inside trick.
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and not ip_is_public(str(literal)):
        raise UnsafeURL("Internal/private network addresses are not scannable.")

    addresses = resolve_public_addresses(host)
    return {"parsed": parsed, "host": host, "port": port or (443 if parsed.scheme == "https" else 80),
            "addresses": addresses}


@contextlib.contextmanager
def _pinned_dns(host: str, addresses: list):
    """Force *host* to resolve to the already-validated addresses."""
    family = socket.AF_INET6 if ":" in addresses[0] else socket.AF_INET
    target = [a for a in addresses if ipaddress.ip_address(a).version == (6 if family == socket.AF_INET6 else 4)]
    chosen = target[0] if target else addresses[0]

    original = socket.getaddrinfo

    def pinned(hostname, *args, **kwargs):
        if isinstance(hostname, str) and hostname.lower().rstrip(".") == host.lower().rstrip("."):
            return original(chosen, *args, **kwargs)
        return original(hostname, *args, **kwargs)

    socket.getaddrinfo = pinned
    try:
        yield
    finally:
        socket.getaddrinfo = original


def safe_get(url: str, timeout: int = DEFAULT_TIMEOUT, max_bytes: int = 400_000,
             headers: dict = None) -> dict:
    """Fetch *url* over validated hops only.

    Returns {"response", "final_url", "redirects", "history", "blocked_reason",
    "error"}. Never raises for network-level failures; raises nothing at all,
    so callers must check the keys. UnsafeURL conditions are reported in
    blocked_reason so the UI can say why a target was refused.
    """
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)

    session = requests.Session()
    current = url
    history = []
    started = time.perf_counter()

    def _fail(final=current, blocked=None, error=None, resp=None, unresolvable=False):
        return {"response": resp, "final_url": final,
                "redirects": len(history) - (1 if resp is not None else 0),
                "history": history, "blocked_reason": blocked, "error": error,
                "unresolvable": unresolvable,
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 2)}

    for hop in range(MAX_REDIRECTS + 1):
        try:
            details = validate_target(current)
        except UnresolvableHost as exc:
            # Dead/expired domain: a connectivity failure, not a refusal.
            return _fail(error=exc.reason, unresolvable=True)
        except UnsafeURL as exc:
            return _fail(blocked=exc.reason)
        except Exception as exc:
            return _fail(error=str(exc))

        try:
            with _pinned_dns(details["host"], details["addresses"]):
                resp = session.get(current, headers=hdrs, timeout=timeout,
                                   allow_redirects=False, stream=True)
        except requests.exceptions.RequestException as exc:
            return _fail(error=str(exc))

        history.append({"url": current, "status": resp.status_code})

        if resp.is_redirect and "Location" in resp.headers:
            resp.close()
            if hop == MAX_REDIRECTS:
                return _fail(blocked=f"Too many redirects (limit {MAX_REDIRECTS}).")
            current = urljoin(current, resp.headers["Location"])
            continue

        # Non-redirect: read a bounded body so a huge page can't exhaust memory.
        try:
            body = resp.raw.read(max_bytes, decode_content=True)
        except Exception:
            body = getattr(resp, "content", b"") or b""
        resp._content = body
        resp.close()
        return _fail(final=current, resp=resp)

    return _fail(blocked="Redirect chain too long.")
