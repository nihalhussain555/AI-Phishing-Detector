"""Single place that runs a scan and records it.

Both the HTML form routes and the JSON API call in here so the two can
never disagree about what a "scan" means, what gets persisted, or how the
history row is shaped.
"""

import logging

from datetime import datetime, timezone

from database.mongodb import db_available, scans_collection
from services.explain_service import explain_scan as build_explanation
from services.explain_service import llm_narrative
from services.report_generator import ReportGenerator
from services.risk_engine import RiskEngine
from utils.validators import validate_url, validate_url_list

logger = logging.getLogger(__name__)

# One engine per process. PhishingML caches its model, so this also keeps
# the network services' connection state reusable across requests.
_engine = RiskEngine()

SCAN_TYPES = ("url", "email", "qr", "website", "bulk")


def _persist(doc):
    """Best-effort history write. A database problem must not turn a
    completed scan into a failed one, but it must be visible in logs."""
    if not (db_available and scans_collection is not None):
        logger.warning("[ScanService] MongoDB unavailable - scan not recorded.")
        return None
    try:
        result = scans_collection.insert_one(doc)
        return str(result.inserted_id)
    except Exception as exc:
        logger.error("[ScanService] History insert failed: %s", exc)
        return None


def engine():
    """The process-wide RiskEngine, for modules that need to score a link
    found inside an email or a QR payload without building a second one."""
    return _engine


def scan_url(raw_input, scan_type="url"):
    """Validate, analyse and record one URL. Returns the stored report."""
    url = validate_url(raw_input)
    risk_result = _engine.analyze_url(url)
    report = ReportGenerator.generate_scan_report(risk_result)
    # Persisted with the scan so a history view can re-explain an old result
    # without re-fetching a page that may have changed in the meantime.
    report["explanation"] = build_explanation(risk_result)
    # Bulk runs one scan per line, so it stops at the rule-based explanation
    # rather than paying a narrative round trip for every item in the batch.
    if scan_type != "bulk":
        report["explanation"]["narrative"] = llm_narrative(report["explanation"])

    doc = {
        "url": url,
        "scan_type": scan_type,
        "prediction": risk_result["classification"],
        "severity": risk_result.get("severity", "Unknown"),
        "risk_score": risk_result["overall_risk_score"],
        "confidence": risk_result.get("confidence"),
        "created_at": datetime.now(timezone.utc),
        "report": report,
    }
    scan_id = _persist(doc)
    # MongoDB injects an _id; expose it as a plain string for API clients.
    report["scan_id"] = scan_id
    report["created_at"] = doc["created_at"].isoformat()
    return report


def scan_bulk(raw_list):
    """Scan a list of URLs sequentially with per-item isolation.

    A single bad or unreachable target reports its own failure rather than
    aborting the batch, since one timeout on item 7 of 20 should not lose
    the six results already produced.
    """
    urls = validate_url_list(raw_list)
    results = []
    for url in urls:
        try:
            results.append({"input": url, "ok": True, "report": scan_url(url, scan_type="bulk")})
        except Exception as exc:
            logger.warning("[ScanService] Bulk item failed for %s: %s", url, exc)
            results.append({"input": url, "ok": False, "error": str(exc)[:200]})
    return {
        "requested": len(urls),
        "completed": sum(1 for r in results if r["ok"]),
        "failed": sum(1 for r in results if not r["ok"]),
        "results": results,
    }


def scan_email(raw, display_name=None):
    """Analyse one message (.eml bytes or pasted source) and record it.

    The history row keeps a real URL when the message contains one, because
    the dashboard's "most targeted domains" aggregation reads that column. A
    message with no link stores an empty address rather than an invented one,
    and is identified in the UI by the subject carried in its report.
    """
    from services.email_service import analyse as analyse_message

    report = analyse_message(raw)
    summary = report["summary"]
    links = report["details"].get("links") or []
    url = max(links, key=lambda l: l["ml_risk"])["href"] if links else ""

    return _record(report, scan_type="email", url=url,
                   prediction=summary["classification"], severity=summary["severity"],
                   risk_score=summary["risk_score"], confidence=summary["confidence"],
                   subject=summary["subject"], sender=summary["from"])


def scan_qr(image_bytes, display_name=None):
    """Decode and analyse one uploaded QR image, then record the scan."""
    from services.qr_service import analyse as analyse_image

    report = analyse_image(image_bytes)
    summary = report["summary"]

    return _record(report, scan_type="qr", url=summary.get("destination") or "",
                   prediction=summary["classification"], severity=summary["severity"],
                   risk_score=summary["risk_score"], confidence=summary["confidence"],
                   subject=display_name or "Uploaded QR image")


def _record(report, *, scan_type, url, prediction, severity, risk_score, confidence,
            subject=None, sender=None):
    """Shared persistence for the non-URL scan types.

    Same shape as scan_url's document so history, analytics and export read
    one schema for every scan type; only 'url' can be empty, and then the
    report itself supplies the identifying text.
    """
    explanation = report.get("explanation")
    if explanation is not None:
        explanation["narrative"] = llm_narrative(explanation)

    doc = {
        "url": url,
        "scan_type": scan_type,
        "prediction": prediction,
        "severity": severity,
        "risk_score": risk_score,
        "confidence": confidence,
        "created_at": datetime.now(timezone.utc),
        "report": report,
    }
    if subject:
        doc["subject"] = subject[:300]
    if sender:
        doc["sender"] = sender[:200]

    scan_id = _persist(doc)
    report["scan_id"] = scan_id
    report["created_at"] = doc["created_at"].isoformat()
    return report
