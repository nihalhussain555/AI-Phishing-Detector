"""CSRF protection for the few routes that change state.

The app has no accounts and no stored user data beyond scan history, so the
only destructive endpoint is the history delete. It is protected with a
signed token bound to the browser's Flask session rather than a full form
framework: the token cannot be forged without the server secret, and a
cross-site POST carries no session cookie (SameSite Lax), so an attacker's
form cannot produce a value that validates.
"""

import functools
import secrets

from flask import abort, current_app, request, session
from itsdangerous import BadSignature, SignatureExpired, URLSafeSerializer

from config import Config

#: Must outlive a page left open in a tab, or the button stops working; must
#: not be permanent, or a stolen token becomes a permanent grant.
TOKEN_MAX_AGE_SECONDS = Config.SESSION_LIFETIME_SECONDS

_SESSION_KEY = "_csrf_nonce"

_serializer = None
_serializer_key = None


def _serializer_for(key):
    global _serializer, _serializer_key
    if _serializer is None or _serializer_key != key:
        _serializer = URLSafeSerializer(key, salt="csrf")
        _serializer_key = key
    return _serializer


def csrf_token():
    """A signed, expiring token tied to this browser's session.

    Minting one writes a session cookie: the random nonce lives in the
    signed cookie as well as in the token, so validating a submission means
    comparing the two rather than trusting either alone.
    """
    nonce = session.get(_SESSION_KEY)
    if not nonce:
        nonce = secrets.token_urlsafe(32)
        session[_SESSION_KEY] = nonce
        session.permanent = True
    return _serializer_for(current_app.secret_key).dumps({"n": nonce})


def csrf_token_for_forms():
    """The token, or None when this browser has no session yet.

    Read-only pages must not mint a session cookie just to fill a hidden
    input on a form they will never submit, so the value appears only once a
    session is genuinely in play. Pages that do carry a state-changing form
    call :func:`csrf_token` from the view instead.
    """
    return csrf_token() if session.get(_SESSION_KEY) else None


def csrf_protected(view):
    """Reject a state-changing POST that did not carry this session's token."""

    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if request.method != "POST":
            return view(*args, **kwargs)
        supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not supplied:
            abort(400, description="Missing CSRF token.")
        try:
            payload = _serializer_for(current_app.secret_key).loads(
                supplied, max_age=TOKEN_MAX_AGE_SECONDS)
        except (BadSignature, SignatureExpired):
            abort(400, description="Expired or invalid CSRF token.")
        nonce = payload.get("n") if isinstance(payload, dict) else None
        if not nonce or not secrets.compare_digest(nonce, session.get(_SESSION_KEY) or ""):
            abort(400, description="CSRF token does not match this session.")
        return view(*args, **kwargs)

    return wrapper
