import logging
import os
import sys
import time

from flask import Flask, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from rate_limits import limiter, rate_limit_key
from routes.api_routes import api_bp
from routes.dashboard_routes import dashboard_bp
from routes.email_routes import email_bp
from routes.history_routes import history_bp
from routes.qr_routes import qr_bp
from routes.scan_routes import scan_bp
from routes.verify_routes import verify_bp
from utils.csrf import csrf_token_for_forms


def configure_logging(app):
    """Structured, levelled logs. Render captures stdout, so this is what
    shows up in the deployment log stream."""
    level = logging.DEBUG if os.getenv("FLASK_DEBUG", "false").lower() == "true" else logging.INFO
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s [%(name)s] %(message)s"
    ))
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    app.logger.setLevel(level)
    # Quiet libraries that spam at INFO on every request.
    for noisy in ("urllib3", "requests", "bson", "pymongo"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def create_app():
    app = Flask(__name__)
    configure_logging(app)

    # Render terminates TLS at its own load balancer, so every request
    # arrives from that proxy's address. Without trusting the forwarded
    # header the rate limiter would key every visitor on the internet to the
    # same bucket and the whole site would 429 after a few dozen page views.
    # Only one hop is trusted, which is exactly what the platform adds.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=0)

    # A generated key keeps the app bootable when the variable is unset, but
    # it changes on every restart and differs per worker, so flash messages
    # and any cookie-signed state break. Set SECRET_KEY in the deployment to
    # make them stable.
    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY") or os.urandom(32).hex()
    # The state-changing forms here are same-origin only, so Lax keeps the
    # session cookie from riding along on a cross-site POST, which is what the
    # CSRF token below is checked against.
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["PERMANENT_SESSION_LIFETIME"] = config.Config.SESSION_LIFETIME_SECONDS
    # The framework-level ceiling is the largest of the per-feature ones;
    # each upload route then enforces its own, smaller limit after checking
    # the filename, so an oversized .eml is refused by the analyser that
    # knows its limit rather than by a generic 413.
    app.config["MAX_CONTENT_LENGTH"] = max(config.Config.MAX_UPLOAD_BYTES,
                                           config.Config.QR_MAX_UPLOAD_BYTES)
    app.config["RATE_LIMIT_DEFAULT"] = config.Config.RATE_LIMIT_DEFAULT
    app.config["RATE_LIMIT_SCAN"] = config.Config.RATE_LIMIT_SCAN
    app.config["MAX_UPLOAD_BYTES"] = config.Config.MAX_UPLOAD_BYTES
    app.config["QR_MAX_UPLOAD_BYTES"] = config.Config.QR_MAX_UPLOAD_BYTES
    app.config["ALLOWED_UPLOAD_EXTENSIONS"] = config.Config.ALLOWED_UPLOAD_EXTENSIONS

    _register_blueprints(app)
    # Must come after the blueprints are registered: the limiter builds its
    # endpoint -> view-function map here, so decorating before this point
    # leaves every route-specific limit unresolvable at request time.
    limiter.init_app(app)
    _register_error_handling(app)
    _register_security_headers(app, config.Config.CORS_ORIGIN)
    _register_theme(app)

    @app.before_request
    def _start_timer():
        g.request_started = time.perf_counter()

    @app.after_request
    def _log_request(response):
        elapsed = (time.perf_counter() - getattr(g, "request_started", time.perf_counter())) * 1000
        # The query string can carry user-supplied URLs, so log the path only.
        app.logger.info("%s %s -> %s (%.0f ms)", request.method, request.path,
                        response.status_code, elapsed)
        return response

    @app.route("/")
    def home():
        return render_template("index.html")

    @app.route("/health")
    def health():
        """Liveness plus a real dependency round trip, for Render health checks.

        The model loads lazily so a heavy or missing artifact can never block
        boot, which means the first probe is what actually proves it can be
        read - that cost is paid once, here, rather than on a visitor's scan.
        """
        from database.mongodb import db_available, mongo_configured
        from services.phishing_ml import ensure_model, model_available
        from services import email_ml

        payload = {
            "status": "ok",
            "database": "connected" if db_available else (
                "configured_unreachable" if mongo_configured else "not_configured"),
            "ml_model": "loaded" if ensure_model() else "unavailable",
            # Reported, not gated: an email verdict is assembled mainly from
            # the rule layer, and behaviour was measured at full marks with
            # this artifact absent. Marking the service degraded over it would
            # overstate a weak corroborating signal - but it stays visible so a
            # silent fallback is at least observable.
            "email_content_model": "loaded" if email_ml.ensure_model() else "unavailable",
            "version": os.getenv("APP_VERSION", "1.0"),
        }
        # A deployment whose classifier artifact cannot be read is not healthy:
        # every scan would silently fall back to rules alone.
        if payload["ml_model"] != "loaded":
            payload["status"] = "degraded"
            return jsonify(payload), 503
        return jsonify(payload), 200

    @app.errorhandler(404)
    def not_found(e):
        if _wants_json():
            return jsonify({"error": "not_found", "message": "No such endpoint."}), 404
        return render_template("result.html", error="Page not found."), 404

    @app.errorhandler(500)
    def server_error(e):
        app.logger.exception("Unhandled server error")
        if _wants_json():
            return jsonify({"error": "server_error", "message": _GENERIC_ERROR}), 500
        return render_template("result.html", error=_GENERIC_ERROR), 500

    return app


_GENERIC_ERROR = "Something went wrong on our end. Please try again."


def _wants_json():
    return request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"


THEME_COOKIE = "pd_theme"


def _register_theme(app):
    """Dark/light switching with no JavaScript at all.

    The switch in the top bar is two ordinary links carrying ?theme=light or
    ?theme=dark. This reads the parameter, remembers the choice in a cookie,
    and hands the effective value to every template, which sets data-theme on
    the root element. With neither present the page follows the visitor's own
    OS preference through a CSS media query.
    """

    @app.before_request
    def _read_theme():
        requested = (request.args.get("theme") or "").lower()
        if requested in ("dark", "light", "auto"):
            # "auto" is stored too: it overwrites the remembered choice with a
            # value that maps to no preference, so the OS setting wins again.
            g.theme = "" if requested == "auto" else requested
            g.theme_chosen = True
        else:
            stored = request.cookies.get(THEME_COOKIE, "")
            g.theme = stored if stored in ("dark", "light") else ""

    @app.after_request
    def _remember_theme(response):
        if getattr(g, "theme_chosen", False):
            response.set_cookie(THEME_COOKIE, g.theme, max_age=60 * 60 * 24 * 365,
                                samesite="Lax")
        return response

    @app.context_processor
    def _expose_shell():
        """Values the navigation shell needs on every HTML page.

        Only module-level readiness booleans and the app version - no
        database query and no model load, so the top bar costs nothing per
        request. Counts that need a query are fetched by the views that
        display them.
        """
        from database.mongodb import db_available
        from services.phishing_ml import model_available
        return {
            "theme": getattr(g, "theme", ""),
            "csrf_token": csrf_token_for_forms,
            "runtime": {
                "model_ready": model_available(),
                "database": bool(db_available),
                "version": os.getenv("APP_VERSION", "1.0"),
            },
        }

    @app.before_request
    def _warm_model():
        """Load the classifier on the first request, off the boot path.

        Render starts the web service immediately and a slow unpickle at
        import time delays every cold start; loading here keeps the process
        up while still making the first scan fast.
        """
        if getattr(app, "_model_warmed", False):
            return
        app._model_warmed = True
        from services.phishing_ml import ensure_model
        from services import email_ml
        ensure_model()
        email_ml.ensure_model()


def _register_blueprints(app):
    app.register_blueprint(scan_bp)
    app.register_blueprint(email_bp)
    app.register_blueprint(qr_bp)
    app.register_blueprint(verify_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(api_bp)


def _register_error_handling(app):
    """One place that turns exceptions into responses. Clients of /api get a
    machine-readable envelope; HTML callers get the friendly result page.
    Server internals are never echoed to the client."""

    @app.errorhandler(Exception)
    def handle_exception(e):
        if isinstance(e, HTTPException):
            if _wants_json():
                return jsonify({"error": e.name, "message": e.description}), e.code
            return e
        app.logger.exception("Unexpected error while handling %s", request.path)
        if _wants_json():
            return jsonify({"error": "internal_error", "message": _GENERIC_ERROR}), 500
        return render_template("result.html", error=_GENERIC_ERROR), 500


def _register_security_headers(app, cors_origin):
    @app.after_request
    def apply_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        # This app is same-origin and template-rendered; API clients are
        # allowed one explicitly configured origin rather than a wildcard,
        # since a wildcard plus credentialed requests would be exploitable.
        if cors_origin:
            response.headers["Access-Control-Allow-Origin"] = cors_origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
        debug_on = os.getenv("FLASK_DEBUG", "false").lower() == "true"
        if not debug_on:
            # The interface is HTML and CSS only - no script runs on these
            # pages, so the policy can forbid it outright. Inline style
            # attributes are still allowed because the CSS charts are fed by
            # custom properties set on the element.
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' "
                "https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; "
                "script-src 'none'; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'"
            )
        return response


app = create_app()

if __name__ == "__main__":
    # Local development only. On Render, gunicorn runs this via the Procfile.
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    port = int(os.getenv("PORT", 5000))
    app.run(debug=debug_mode, host="0.0.0.0", port=port)
