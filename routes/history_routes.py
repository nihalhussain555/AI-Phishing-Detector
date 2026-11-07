import logging
import re
from urllib.parse import quote

from flask import (Blueprint, Response, flash, redirect, render_template,
                   request, url_for)

from database.mongodb import db_available, scans_collection
from rate_limits import PAGE_LIMIT, limiter
from services.export_service import history_pdf, to_csv, to_pdf_bytes
from utils.csrf import csrf_protected, csrf_token
from utils.validators import ValidationError, validate_objectid

logger = logging.getLogger(__name__)

history_bp = Blueprint("history", __name__)

FILTER_SEVERITIES = ("Low", "Medium", "High", "Critical", "Unknown")
FILTER_TYPES = ("url", "email", "qr", "website", "bulk")

#: The list only ever reads these columns. A stored report body is a
#: kilobytes-worth of nested findings per row, and pulling it for every
#: matching row is what turns a few thousand scans into an out-of-memory kill
#: on a free instance.
_LIST_PROJECTION = {"report": 0}
#: The CSV export adds one line of reasoning per row, so it needs just that
#: field from the report rather than the whole document.
_CSV_PROJECTION = {"report.reasoning": 1}

#: Export ceilings. Both formats are built in memory before being sent, so
#: these are what keep a download of a long history inside a free instance.
EXPORT_ROWS = 1000
PDF_ROWS = 200


def _query_from_args():
    """Build a Mongo filter from the UI's query params.

    Values are matched literally and every id is validated before it reaches
    a query, so the filter form cannot be used to inject a pattern.
    """
    query = {}
    severity = request.args.get("severity", "")
    scan_type = request.args.get("type", "")
    search = (request.args.get("q") or "").strip()[:200]

    if severity in FILTER_SEVERITIES:
        query["severity"] = severity
    if scan_type in FILTER_TYPES:
        query["scan_type"] = scan_type
    if search:
        query["url"] = {"$regex": re.escape(search), "$options": "i"}
    return query, {"severity": severity, "type": scan_type, "q": search}


def _load(query, limit=500, projection=None):
    cursor = (scans_collection.find(query, projection or _LIST_PROJECTION)
              .sort("created_at", -1).limit(limit))
    return list(cursor)


@history_bp.route("/history")
@limiter.limit(PAGE_LIMIT)
def history():
    if not (db_available and scans_collection is not None):
        return render_template("history.html", scans=[], filters={}, total=0,
                               db_error="Database is not connected. Set MONGO_URI to enable scan history.")

    query, filters = _query_from_args()
    try:
        total = scans_collection.count_documents(query)
        scans = _load(query)
        db_error = None
    except Exception:
        logger.exception("[History] listing failed")
        scans, total, db_error = [], 0, "Could not load scan history. Please try again."

    # The delete button is the one state-changing form in the app, so this is
    # the page that mints a session in order to bind it a CSRF token. Pages
    # without it never receive a cookie.
    return render_template("history.html", scans=scans, filters=filters, total=total,
                           db_error=db_error, active_filters=query,
                           csrf_input=csrf_token() if scans else None)


#: The sections each result template reads a level below "details". Jinja
#: raises rather than rendering blank when a missing dict is walked into, so
#: a record written by an older build that never stored one of these has to be
#: given the empty shape first; the templates then say "not recorded", which
#: is the true statement about that scan.
_TEMPLATE_SECTIONS = {
    "url": ("connectivity",),
    "email": ("sender", "authentication", "links", "attachments"),
    "qr": ("image", "codes"),
}
_TEMPLATE_LISTS = {"links", "attachments", "codes"}

#: Scan types recorded before the column existed used a label instead.
_LEGACY_SCAN_TYPES = {"Email Report": "email", "QR Code Report": "qr"}


def _ensure(mapping, key, default):
    """Set a missing or null section to its empty shape, without touching a
    value that is genuinely there."""
    if not isinstance(mapping.get(key), type(default)):
        mapping[key] = default
    return mapping[key]


def _prepare_report(doc, scan_type):
    """Return the stored report in the shape the result templates index into."""
    report = dict(doc.get("report") or {})
    summary = _ensure(report, "summary", {})
    details = _ensure(report, "details", {})
    _ensure(report, "reasoning", [])
    for section in _TEMPLATE_SECTIONS.get(scan_type, _TEMPLATE_SECTIONS["url"]):
        _ensure(details, section, [] if section in _TEMPLATE_LISTS else {})
    if scan_type == "email":
        _ensure(details["authentication"], "results", {})
    report["scan_id"] = str(doc.get("_id") or "")
    report["created_at"] = doc["created_at"].isoformat() if doc.get("created_at") else None
    return report, summary, details


@history_bp.route("/history/<scan_id>")
@limiter.limit(PAGE_LIMIT)
def scan_detail(scan_id):
    """Re-open a stored scan.

    The report is rendered from what was recorded at the time, not from a
    fresh fetch: a page that existed during the scan may be gone now, and a
    history view must show the evidence the verdict was actually based on.
    """
    if not (db_available and scans_collection is not None):
        return render_template("result.html", error="History storage is not configured.")
    try:
        validate_objectid(scan_id)
        from bson.objectid import ObjectId
        doc = scans_collection.find_one({"_id": ObjectId(scan_id)})
    except Exception:
        return render_template("result.html", error="Unknown scan record."), 404
    if not doc:
        return render_template("result.html", error="Unknown scan record."), 404

    stored_type = doc.get("scan_type") or (doc.get("report") or {}).get("report_type") or "url"
    scan_type = _LEGACY_SCAN_TYPES.get(stored_type, stored_type)
    report, summary, _details = _prepare_report(doc, scan_type)

    if scan_type == "email":
        return render_template("email_result.html", report=report, stored=True)
    if scan_type == "qr":
        return render_template("qr_result.html", report=report,
                               filename=doc.get("subject") or "stored image", stored=True)

    def _value(top, nested):
        return doc.get(top) if doc.get(top) is not None else summary.get(nested)

    return render_template("result.html",
                           url=doc.get("url") or summary.get("url") or "",
                           prediction=doc.get("prediction") or summary.get("classification"),
                           risk_score=_value("risk_score", "risk_score"),
                           severity=doc.get("severity") or summary.get("severity"),
                           confidence=_value("confidence", "confidence"),
                           report=report, stored=True)


@history_bp.route("/history/<scan_id>/delete", methods=["POST"])
@csrf_protected
def delete_scan(scan_id):
    """HTML form delete. The id is validated and the row is matched exactly,
    so this can only ever remove the one record the button referred to. The
    csrf decorator means a form posted from another site cannot reach it."""
    if not (db_available and scans_collection is not None):
        flash("History storage is not configured.", "error")
        return redirect(url_for("history.history"))
    try:
        validate_objectid(scan_id)
        from bson.objectid import ObjectId
        result = scans_collection.delete_one({"_id": ObjectId(scan_id)})
    except ValidationError:
        flash("That scan record is not valid.", "error")
        return redirect(url_for("history.history"))
    except Exception:
        flash("Could not delete that scan.", "error")
        return redirect(url_for("history.history"))

    if result.deleted_count == 0:
        flash("That scan record no longer exists.", "error")
    else:
        flash("Scan removed from history.", "success")
    return redirect(url_for("history.history"))


@history_bp.route("/history/export.csv")
@limiter.limit(PAGE_LIMIT)
def export_csv():
    if not (db_available and scans_collection is not None):
        return render_template("result.html", error="History storage is not configured.")
    query, _ = _query_from_args()
    try:
        rows = _load(query, limit=EXPORT_ROWS, projection=_CSV_PROJECTION)
    except Exception:
        logger.exception("[History] CSV export query failed")
        return render_template("result.html", error="Could not export history.")
    body = to_csv(rows)
    filename = quote(f"phishing-scans-{_stamp()}.csv")
    return Response(body.encode("utf-8"), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


@history_bp.route("/history/report.pdf")
@limiter.limit(PAGE_LIMIT)
def export_pdf():
    """Current filtered history as a summary PDF."""
    if not (db_available and scans_collection is not None):
        return render_template("result.html", error="History storage is not configured.")
    query, _ = _query_from_args()
    try:
        rows = _load(query, limit=PDF_ROWS)
    except Exception:
        logger.exception("[History] PDF export query failed")
        return render_template("result.html", error="Could not build the report.")

    data = history_pdf(rows, query)
    filename = quote(f"phishing-security-report-{_stamp()}.pdf")
    return Response(data, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


@history_bp.route("/history/<scan_id>/report.pdf")
@limiter.limit(PAGE_LIMIT)
def export_single_pdf(scan_id):
    if not (db_available and scans_collection is not None):
        return render_template("result.html", error="History storage is not configured.")
    try:
        validate_objectid(scan_id)
        from bson.objectid import ObjectId
        doc = scans_collection.find_one({"_id": ObjectId(scan_id)})
    except (ValidationError, Exception):
        logger.exception("[History] PDF lookup failed for %s", scan_id[:24])
        return render_template("result.html", error="Unknown scan record.")
    if not doc:
        return render_template("result.html", error="Unknown scan record.")
    try:
        data = to_pdf_bytes(doc.get("report") or {}, doc)
    except Exception:
        logger.exception("[History] PDF rendering failed for %s", scan_id[:24])
        return render_template("result.html", error="This report could not be rendered.")
    filename = quote(f"scan-report-{scan_id[:8]}.pdf")
    return Response(data, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


def _stamp():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
