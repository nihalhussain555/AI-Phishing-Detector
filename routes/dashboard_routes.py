"""The read-only overview pages: dashboard, analytics, threat intelligence,
settings.

Every number on these pages is aggregated from stored scans by
services/analytics_service.py. When there is no data the templates show an
empty state instead of a plausible-looking zero-filled chart, and when the
database is unreachable they say so rather than showing a silent blank.
"""

import logging
import os

from flask import Blueprint, render_template, request

from config import Config
from database.mongodb import db_available, scans_collection
from services.analytics_service import summary

logger = logging.getLogger(__name__)

dashboard_bp = Blueprint("dashboard", __name__)

WINDOWS = (7, 14, 30, 90)


def _resolve_window(default=14):
    raw = request.view_args.get("days") if request.view_args else None
    return raw if raw in WINDOWS else default


def _load_stats(days):
    """Real aggregates, or (None, reason) when they cannot be computed."""
    if not (db_available and scans_collection is not None):
        return None, "Database is not connected. Set MONGO_URI to enable scan history and analytics."
    try:
        return summary(scans_collection, days=days), None
    except Exception as exc:
        logger.error("[Dashboard] analytics aggregation failed: %s", exc)
        return None, f"Could not load analytics from the database: {exc}"


@dashboard_bp.route("/dashboard")
@dashboard_bp.route("/dashboard/<int:days>")
def dashboard(days=None):
    """Security operations overview for the selected window."""
    window = days if days in WINDOWS else 14
    stats, db_error = _load_stats(window)
    return render_template("dashboard.html", stats=stats, window_days=window,
                           windows=WINDOWS, db_error=db_error,
                           recent_scans=_recent_scans())


def _recent_scans(limit=6):
    """The newest stored scans of any severity, for the results cards.

    stats.recent_alerts is deliberately limited to High and Critical, which
    leaves the board silent on a quiet day. These are the same stored rows,
    projection without the report body, so the cards show only real,
    previously computed verdicts.
    """
    if not (db_available and scans_collection is not None):
        return []
    try:
        cursor = (scans_collection.find({}, {"report": 0})
                  .sort("created_at", -1).limit(limit))
        return list(cursor)
    except Exception as exc:
        logger.error("[Dashboard] recent scans query failed: %s", exc)
        return []


@dashboard_bp.route("/analytics")
@dashboard_bp.route("/analytics/<int:days>")
def analytics(days=None):
    """The same aggregates with the trend and breakdown sections expanded."""
    window = _resolve_window(30)
    stats, db_error = _load_stats(window)
    return render_template("analytics.html", stats=stats, window_days=window,
                           windows=WINDOWS, db_error=db_error)


@dashboard_bp.route("/threat-intel")
def threat_intel():
    """What this deployment's own history says is being attacked.

    Deliberately limited to observations this scanner made: the trained
    classifier's attributions, the domains seen most often, and the current
    high/critical alerts. Third-party reputation feeds are not consulted, so
    nothing here claims to know a domain's age, owner or blocklist status.
    """
    stats, db_error = _load_stats(30)
    return render_template("threat_intel.html", stats=stats, window_days=30,
                           windows=WINDOWS, db_error=db_error,
                           feeds=_feed_status())


def _feed_status():
    """Which optional intelligence sources are configured, by key presence.

    Only the boolean is exposed - a key's value never reaches a template, a
    log line or an API response.
    """
    return [
        {"name": "Groq explanation model", "purpose": "Re-wording these findings into plain "
         "English. Never used for classification.",
         "ready": bool(os.getenv("GROQ_API_KEY"))},
        {"name": "MongoDB Atlas history store", "purpose": "Scan records behind every number here.",
         "ready": bool(db_available and scans_collection is not None)},
        {"name": "XGBoost URL classifier", "purpose": "The 45-feature lexical model that scores "
         "each address.", "ready": _model_ready()},
        {"name": "Third-party reputation feeds", "purpose": "VirusTotal / Google Safe Browsing / "
         "domain age. Not enabled in this build, so scans do not claim their results.",
         "ready": False},
    ]


def _model_ready():
    try:
        from services.phishing_ml import model_ready
        return bool(model_ready)
    except Exception:
        return False


@dashboard_bp.route("/settings")
def settings():
    """Runtime state and security posture. Read-only by design: this build has
    no accounts and nothing here to persist, so the page reports the effective
    configuration instead of offering inputs that would not be saved."""
    total = None
    if db_available and scans_collection is not None:
        try:
            total = scans_collection.count_documents({})
        except Exception as exc:
            logger.error("[Settings] history count failed: %s", exc)

    return render_template("settings.html",
                           db_available=bool(db_available and scans_collection is not None),
                           scans_recorded=total,
                           model_ready=_model_ready(),
                           llm_enabled=bool(os.getenv("GROQ_API_KEY")),
                           llm_model=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
                           limits={"Default rate limit": Config.RATE_LIMIT_DEFAULT,
                                   "Scan rate limit": Config.RATE_LIMIT_SCAN,
                                   "Message upload ceiling": f"{Config.MAX_UPLOAD_BYTES // 1024} KB",
                                   "QR image ceiling": f"{Config.QR_MAX_UPLOAD_BYTES // 1024} KB",
                                   "URLs per bulk scan": 50},
                           allowed_uploads=sorted(Config.ALLOWED_UPLOAD_EXTENSIONS),
                           cors_origin=Config.CORS_ORIGIN or "same-origin only")
