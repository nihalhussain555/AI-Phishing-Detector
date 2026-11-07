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

2. Address pinning. Validating and then letting the HTTP stack resolve the
   name again would leave a TOCTOU gap (rebinding: first lookup public,
   second lookup 169.254.169.254). So the connection is opened directly to
   the address that was validated. TLS is unaffected - the original hostname
   is still used for SNI, certificate verification and hostname matching,
   only the socket destination is fixed.

   This is done with a per-session transport adapter rather than by
   patching socket.getaddrinfo. A global patch would apply to every thread
   in the process at once, so two concurrent scans would resolve each
   other's hostnames - and the deployed app serves requests on threads.

Redirects are followed by hand rather than by requests' allow_redirects, so
each hop is validated on the same terms; a public site that 302s to a
loopback address is exactly as dangerous as one that starts there.
"""

import ipaddress
import socket
import time
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection

MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 10
MAX_TIMEOUT = 15
#: Wall-clock ceiling for a whole fetch including redirects. Keeps one
#: unreachable target with a redirect chain from eating an entire request.
OVERALL_BUDGET_SECONDS = 20
ALLOWED_PORTS = {80, 443, 8080, 8443}
#: Chunk size for the bounded body read. A crafted response must not be able
#: to make us buffer more than max_bytes plus one chunk.
READ_CHUNK = 64 * 1024
USER_AGENT = "AI-Phishing-Detector/1.0 (+security scanner)"


def budget_from_deadline(deadline, default: float = OVERALL_BUDGET_SECONDS) -> float:
    """Seconds left before an absolute perf_counter() deadline.

    Callers thread one deadline through several hops, while safe_get measures
    its own clock from the moment it is entered; this converts between the
    two. A deadline already passed yields a very small positive budget, which
    makes the fetch fail fast with a timeout rather than hang.
    """
    if deadline is None:
        return default
    return max(deadline - time.perf_counter(), 0.05)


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

    try:
        port = parsed.port
    except ValueError:
        raise UnsafeURL("URL has an invalid port.")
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
    return {"parsed": parsed, "host": host,
            "port": port or (443 if parsed.scheme == "https" else 80),
            "addresses": addresses}


def _pin_connection(conn_cls, address: str, hostname: str):
    """Connection class that dials *address* while identifying as *hostname*."""

    class PinnedConnection(conn_cls):
        def __init__(self, *args, **kwargs):
            kwargs["host"] = address
            if conn_cls is HTTPSConnection:
                # SNI + certificate chain + hostname check all stay bound to
                # the name the user asked for, never to the IP we dial.
                kwargs["server_hostname"] = hostname
                kwargs["assert_hostname"] = hostname
            super().__init__(*args, **kwargs)

        @property
        def host(self):
            return self._pd_hostname

        @host.setter
        def host(self, value):
            self._pd_hostname = value

    return PinnedConnection


class PinnedAdapter(HTTPAdapter):
    """Transport adapter that only ever connects to one validated address."""

    def __init__(self, address: str, hostname: str):
        self._address = address
        self._hostname = hostname
        super().__init__(); self.max_retries = 0

    def _pool_args_for_request(self, request, verify, cert):
        args = super()._pool_args_for_request(request, verify, cert)
        args["connection_pool_cls"] = _pin_connection(
            HTTPSConnection if request.url.startswith("https") else HTTPConnection,
            self._address, self._hostname)
        return args


def _pick_address(details: dict, port: int) -> str:
    """Prefer IPv4: Render's free instances frequently lack egress on v6."""
    addresses = details["addresses"]
    try:
        socket.socket(socket.AF_INET).close()
    except OSError:
        pass
    else:
        v4 = [a for a in addresses if ":" not in a]
        if v4:
            return v4[0]
    return addresses[0]


def _read_capped(response, max_bytes: int) -> bytes:
    """Read at most *max_bytes* of the body, in bounded chunks.

    Never falls back to response.content: that would pull an arbitrarily
    large body into memory on exactly the response that failed to read.
    """
    buffer = bytearray()
    try:
        for chunk in response.iter_content(chunk_size=READ_CHUNK):
            if not chunk:
                continue
            buffer += chunk
            if len(buffer) >= max_bytes:
                break
    except Exception:
        # A truncated body is still useful evidence; what matters is that we
        # stop at the ceiling rather than retrying with an unbounded read.
        pass
    return bytes(buffer[:max_bytes])


def safe_get(url: str, timeout: int = DEFAULT_TIMEOUT, max_bytes: int = 400_000,
             headers: dict = None, budget: float = OVERALL_BUDGET_SECONDS) -> dict:
    """Fetch *url* over validated hops only.

    Returns {"response", "final_url", "redirects", "history", "blocked_reason",
    "error", "unresolvable", "ssl_rejected"}. Never raises for network-level
    failures; raises nothing at all, so callers must check the keys. UnsafeURL
    conditions are reported in blocked_reason so the UI can say why a target
    was refused, and an untrusted certificate arrives in ssl_rejected rather
    than being lumped in with a dead host.

    *budget* caps the whole redirect chain in wall-clock seconds, so a slow
    target cannot push the request past the worker timeout.
    """
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)

    timeout = min(timeout, MAX_TIMEOUT)
    current = url
    history = []
    started = time.perf_counter()

    def _remaining():
        return budget - (time.perf_counter() - started)

    def _fail(final=None, blocked=None, error=None, resp=None, unresolvable=False,
              ssl_rejected=False):
        return {"response": resp, "final_url": final or current,
                "redirects": len(history) - (1 if resp is not None else 0),
                "history": history, "blocked_reason": blocked, "error": error,
                "unresolvable": unresolvable, "ssl_rejected": ssl_rejected,
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 2)}

    for hop in range(MAX_REDIRECTS + 1):
        if _remaining() <= 0.5:
            return _fail(error="Timed out while following the destination.", resp=None)

        try:
            details = validate_target(current)
        except UnresolvableHost as exc:
            # Dead/expired domain: a connectivity failure, not a refusal.
            return _fail(error=exc.reason, unresolvable=True)
        except UnsafeURL as exc:
            return _fail(blocked=exc.reason)
        except Exception as exc:
            return _fail(error=str(exc))

        session = requests.Session()
        session.mount("http://", PinnedAdapter(
            _pick_address(details, details["port"]), details["host"]))
        session.mount("https://", PinnedAdapter(
            _pick_address(details, details["port"]), details["host"]))

        try:
            resp = session.get(current, headers=hdrs, timeout=max(_remaining(), 1),
                               allow_redirects=False, stream=True, proxies=None)
        except requests.exceptions.SSLError:
            # A server that answered the TLS handshake but whose chain this
            # trust store will not accept. Kept apart from a connection
            # failure on purpose: calling it "no server answered" misreports a
            # live site as dead, and the pages that self-sign precisely to
            # avoid inspection are the ones that benefit from being called
            # unreachable. The reason is logged where it is classified, in
            # ConnectivityService._ssl_details, which retries the handshake.
            return _fail(error="TLS certificate could not be verified.", ssl_rejected=True)
        except requests.exceptions.RequestException as exc:
            return _fail(error=exc.__class__.__name__ + ": connection failed")
        finally:
            session.close()

        history.append({"url": current, "status": resp.status_code})

        if resp.is_redirect and "Location" in resp.headers:
            resp.close()
            if hop == MAX_REDIRECTS:
                return _fail(blocked=f"Too many redirects (limit {MAX_REDIRECTS}).")
            current = urljoin(current, resp.headers["Location"])
            continue

        # Non-redirect: read a bounded body so a huge page can't exhaust memory.
        body = _read_capped(resp, max_bytes)
        resp._content = body
        resp.close()
        return _fail(final=current, resp=resp)

    return _fail(blocked="Redirect chain too long.")
