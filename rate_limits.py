"""Shared rate limiter.

Declared at module level and initialised against the app in app.py so the
route decorators can be applied at definition time. That is not a style
preference: flask-limiter keys route limits by the decorated function's
import path but looks them up by Flask endpoint name, so applying
``limiter.limit(...)`` to ``app.view_functions[...]`` afterwards registers
the limit under a key no request ever matches, and only the default limit
gets enforced.
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config

limiter = Limiter(
    get_remote_address,
    default_limits=[Config.RATE_LIMIT_DEFAULT],
    storage_uri="memory://",
    strategy="fixed-window",
    key_prefix="phish:",
)

# Scanning makes outbound requests, so it is the endpoint worth throttling.
SCAN_LIMIT = Config.RATE_LIMIT_SCAN
BULK_LIMIT = "10 per hour"
