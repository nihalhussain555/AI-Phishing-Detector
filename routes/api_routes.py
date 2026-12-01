"""JSON API.

Same engine and same history store as the HTML interface, exposed for
programmatic use. Responses are a small, stable envelope:
    {"ok": true,  "data": ...}            success
    {"ok": false, "error": "...", ...}    failure (never a stack trace)
"""

import logging
import re

from bson.errors import InvalidId
from bson.objectid import ObjectId
from flask import Blueprint, jsonify, request

from config import Config
from database.mongodb import db_available, scans_collection
from rate_limits import BULK_LIMIT, SCAN_LIMIT, limiter
from routes.email_routes import MAX_PASTE_CHARS
from services.scan_service import scan_bulk, scan_email, scan_url
from utils.validators import ValidationError, clean_text, validate_objectid

logger = logging.getLogger(__name__)

api_bp = Blueprint("api", __name__, url_prefix="/api")

MAX_PAGE = 100


def _fail(message, status=400):
    return jsonify({"ok": False, "error": message}), status


def _page_args():
    try:
        limit = min(max(int(request.args.get("limit", 25)), 1), MAX_PAGE)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        raise ValidationError("limit and offset must be numbers.")
    return limit, offset


@api_bp.route("/scan", methods=["POST"])
@limiter.limit(SCAN_LIMIT)
def api_scan():
    payload = request.get_json(silent=True) or request.form
    target = payload.get("url") if hasattr(payload, "get") else None
    try:
        report = scan_url(target)
    except ValidationError as exc:
        return _fail(str(exc))
    except Exception as exc:
        logger.exception("[API] scan failed")
        return _fail("Scan failed. Please try again.", 500)
    return jsonify({"ok": True, "data": report})


@api_bp.route("/scan/bulk", methods=["POST"])
@limiter.limit(BULK_LIMIT)
def api_scan_bulk():
    payload = request.get_json(silent=True) or {}
    try:
        result = scan_bulk(payload.get("urls"))
    except ValidationError as exc:
        return _fail(str(exc))
    except Exception as exc:
        logger.exception("[API] bulk scan failed")
        return _fail("Bulk scan failed. Please try again.", 500)
    return jsonify({"ok": True, "data": result})


@api_bp.route("/email", methods=["POST"])
@limiter.limit(SCAN_LIMIT)
def api_email():
    """Analyse one message from a JSON body.

    Same engine, same validation and same history row as the form on /email, so
    an API result and a browser result for one message cannot disagree. The body
    key matches the form's textarea (``message_text``); ``message`` is accepted
    as the shorter spelling for API clients. Only the message source is
    uploaded-and-opened nowhere: no attachment is written to disk or parsed,
    here or there.
    """
    payload = request.get_json(silent=True) or request.form
    try:
        source = clean_text(payload.get("message") or payload.get("message_text"),
                            field="message",
                            limit=MAX_PASTE_CHARS, multiline=True)
        report = scan_email(source, display_name="(API submission)")
    except ValidationError as exc:
        return _fail(str(exc))
    except Exception:
        logger.exception("[API] email scan failed")
        return _fail("Email analysis failed. Please try again.", 500)
    return jsonify({"ok": True, "data": report})


@api_bp.route("/history", methods=["GET"])
def api_history():
    if not (db_available and scans_collection is not None):
        return _fail("History storage is not configured.", 503)

    limit, offset = None, None
    try:
        limit, offset = _page_args()
    except ValidationError as exc:
        return _fail(str(exc))

    threat = request.args.get("severity")
    scan_type = request.args.get("type")
    search = (request.args.get("q") or "").strip()

    query = {}
    if threat in ("Low", "Medium", "High", "Critical"):
        query["severity"] = threat
    if scan_type in ("url", "email", "qr", "website", "bulk"):
        query["scan_type"] = scan_type
    if search and len(search) <= 200:
        # Escaped so a user typing regex metacharacters searches for them
        # literally instead of injecting a pattern into the query.
        query["url"] = {"$regex": re.escape(search), "$options": "i"}

    try:
        total = scans_collection.count_documents(query)
        cursor = (scans_collection.find(query, {"report": 0})
                  .sort("created_at", -1).skip(offset).limit(limit))
        items = [{
            "id": str(d["_id"]),
            "url": d.get("url"),
            "scan_type": d.get("scan_type", "url"),
            "prediction": d.get("prediction"),
            "severity": d.get("severity", "Unknown"),
            "risk_score": d.get("risk_score"),
            "confidence": d.get("confidence"),
            "created_at": d["created_at"].isoformat() if d.get("created_at") else None,
        } for d in cursor]
    except Exception as exc:
        logger.error("[API] history query failed: %s", exc)
        return _fail("Could not load history.", 500)

    return jsonify({"ok": True, "data": {"total": total, "limit": limit,
                                         "offset": offset, "items": items}})


@api_bp.route("/history/<scan_id>", methods=["GET"])
def api_history_detail(scan_id):
    if not (db_available and scans_collection is not None):
        return _fail("History storage is not configured.", 503)
    try:
        validate_objectid(scan_id)
        doc = scans_collection.find_one({"_id": ObjectId(scan_id)})
    except (ValidationError, InvalidId):
        return _fail("Unknown scan id.", 404)
    except Exception as exc:
        logger.error("[API] history detail failed: %s", exc)
        return _fail("Could not load that scan.", 500)
    if not doc:
        return _fail("Unknown scan id.", 404)
    report = doc.get("report") or {}
    # A record written before every section existed can carry summary: null,
    # which setdefault would hand back unchanged and then fail the assignment.
    summary = report.get("summary")
    if not isinstance(summary, dict):
        summary = report["summary"] = {}
    summary["url"] = doc.get("url")
    report["scan_id"] = scan_id
    if doc.get("created_at"):
        report["created_at"] = doc["created_at"].isoformat()
    return jsonify({"ok": True, "data": report})


@api_bp.route("/history/<scan_id>", methods=["DELETE"])
def api_history_delete(scan_id):
    if not (db_available and scans_collection is not None):
        return _fail("History storage is not configured.", 503)
    try:
        validate_objectid(scan_id)
        result = scans_collection.delete_one({"_id": ObjectId(scan_id)})
    except (ValidationError, InvalidId):
        return _fail("Unknown scan id.", 404)
    except Exception as exc:
        logger.error("[API] delete failed: %s", exc)
        return _fail("Could not delete that scan.", 500)
    if result.deleted_count == 0:
        return _fail("Unknown scan id.", 404)
    logger.info("[API] Deleted scan %s", scan_id)
    return jsonify({"ok": True, "data": {"deleted": scan_id}})


@api_bp.route("/stats", methods=["GET"])
def api_stats():
    from services.analytics_service import summary
    if not (db_available and scans_collection is not None):
        return _fail("Analytics storage is not configured.", 503)
    try:
        days = min(max(int(request.args.get("days", 14)), 1), 365)
    except ValueError:
        return _fail("days must be a number of days.")
    try:
        return jsonify({"ok": True, "data": summary(scans_collection, days=days)})
    except Exception as exc:
        logger.error("[API] stats failed: %s", exc)
        return _fail("Could not compute analytics.", 500)
