"""Shared rate limiter.

Declared at module level and initialised against the app in app.py so the
route decorators can be applied at definition time. That is not a style
preference: flask-limiter keeps the in-memory counters in the process that
serves the request, and the deployed app runs a single web instance, so a
per-process bucket is the right granularity here.

Keys on the visitor's real address. Render forwards the client through its
load balancer, and app.py applies ProxyFix so request.remote_addr resolves
to that client rather than to the proxy - without it every visitor on the
internet would share one bucket and the site would 429 collectively.
"""

from flask import has_request_context, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config


def rate_limit_key():
    """The visitor's address, falling back to the socket peer.

    IPv4 and IPv6 clients are kept distinct by remote_addr itself; no
    X-Forwarded-For value is read directly here, because ProxyFix has
    already validated and applied the single trusted hop.
    """
    if has_request_context():
        addr = request.remote_addr
        if addr:
            return addr
    return get_remote_address()


limiter = Limiter(
    rate_limit_key,
    default_limits=[Config.RATE_LIMIT_DEFAULT],
    storage_uri="memory://",
    strategy="fixed-window",
    key_prefix="phish:",
)

# Scanning makes outbound requests, so it is the endpoint worth throttling.
SCAN_LIMIT = Config.RATE_LIMIT_SCAN
BULK_LIMIT = "10 per hour"
# Fact-checking fans out to a search engine, several page fetches and an LLM
# call, so it is the most expensive route per request in the app.
VERIFY_LIMIT = "15 per hour"
# Read-only pages: generous enough not to annoy, tight enough to stop a
# scraper turning the aggregation queries into a denial of service.
PAGE_LIMIT = "240 per hour"
UPLOAD_LIMIT = "20 per hour"
