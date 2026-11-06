import re
from urllib.parse import quote

from flask import (Blueprint, Response, flash, redirect, render_template,
                   request, url_for)

from database.mongodb import db_available, scans_collection
from services.export_service import history_pdf, to_csv, to_pdf_bytes
from utils.validators import ValidationError, validate_objectid

history_bp = Blueprint("history", __name__)

FILTER_SEVERITIES = ("Low", "Medium", "High", "Critical", "Unknown")
FILTER_TYPES = ("url", "email", "qr", "website", "bulk")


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


def _load(query, limit=500):
    cursor = scans_collection.find(query).sort("created_at", -1).limit(limit)
    return list(cursor)


@history_bp.route("/history")
def history():
    if not (db_available and scans_collection is not None):
        return render_template("history.html", scans=[], filters={}, total=0,
                               db_error="Database is not connected. Set MONGO_URI to enable scan history.")

    query, filters = _query_from_args()
    try:
        total = scans_collection.count_documents(query)
        scans = _load(query)
        db_error = None
    except Exception as e:
        scans, total, db_error = [], 0, f"Could not load scan history: {e}"

    return render_template("history.html", scans=scans, filters=filters, total=total,
                           db_error=db_error, active_filters=query)


@history_bp.route("/history/<scan_id>")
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

    report = doc.get("report") or {}
    report["scan_id"] = scan_id
    if doc.get("created_at"):
        report["created_at"] = doc["created_at"].isoformat()
    scan_type = doc.get("scan_type", "url")

    if scan_type == "email":
        return render_template("email_result.html", report=report, stored=True)
    if scan_type == "qr":
        return render_template("qr_result.html", report=report,
                               filename=doc.get("subject") or "stored image", stored=True)

    summary = report.get("summary") or {}
    return render_template("result.html",
                           url=doc.get("url") or summary.get("url") or "",
                           prediction=doc.get("prediction") or summary.get("classification"),
                           risk_score=doc.get("risk_score") if doc.get("risk_score") is not None
                           else summary.get("risk_score"),
                           severity=doc.get("severity") or summary.get("severity"),
                           confidence=doc.get("confidence") if doc.get("confidence") is not None
                           else summary.get("confidence"),
                           report=report, stored=True)


@history_bp.route("/history/<scan_id>/delete", methods=["POST"])
def delete_scan(scan_id):
    """HTML form delete. The id is validated and the row is matched exactly,
    so this can only ever remove the one record the button referred to."""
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
def export_csv():
    if not (db_available and scans_collection is not None):
        return render_template("result.html", error="History storage is not configured.")
    query, _ = _query_from_args()
    try:
        rows = _load(query, limit=5000)
    except Exception:
        return render_template("result.html", error="Could not export history.")
    body = to_csv(rows)
    filename = quote(f"phishing-scans-{_stamp()}.csv")
    return Response(body.encode("utf-8"), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


@history_bp.route("/history/report.pdf")
def export_pdf():
    """Current filtered history as a summary PDF."""
    if not (db_available and scans_collection is not None):
        return render_template("result.html", error="History storage is not configured.")
    query, _ = _query_from_args()
    try:
        rows = _load(query, limit=200)
    except Exception:
        return render_template("result.html", error="Could not build the report.")

    data = history_pdf(rows, query)
    filename = quote(f"phishing-security-report-{_stamp()}.pdf")
    return Response(data, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


@history_bp.route("/history/<scan_id>/report.pdf")
def export_single_pdf(scan_id):
    if not (db_available and scans_collection is not None):
        return render_template("result.html", error="History storage is not configured.")
    try:
        validate_objectid(scan_id)
        from bson.objectid import ObjectId
        doc = scans_collection.find_one({"_id": ObjectId(scan_id)})
    except (ValidationError, Exception):
        return render_template("result.html", error="Unknown scan record.")
    if not doc:
        return render_template("result.html", error="Unknown scan record.")
    data = to_pdf_bytes(doc.get("report") or {}, doc)
    filename = quote(f"scan-report-{scan_id[:8]}.pdf")
    return Response(data, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


def _stamp():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
