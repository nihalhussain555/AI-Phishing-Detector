"""Single place that runs a scan and records it.

Both the HTML form routes and the JSON API call in here so the two can
never disagree about what a "scan" means, what gets persisted, or how the
history row is shaped.
"""

import logging
import threading
import time

from datetime import datetime, timezone

from database.mongodb import db_available, scans_collection
from services.explain_service import explain_scan as build_explanation
from services.explain_service import llm_narrative
from services.report_generator import ReportGenerator
from services.risk_engine import RiskEngine
from utils.validators import validate_url, validate_url_list

logger = logging.getLogger(__name__)

# One engine per process, built on first use. PhishingML caches its model, so
# this also keeps the network services' connection state reusable across
# requests. Building it at import time would make an unreadable model
# artifact fatal to the whole process, so it happens lazily instead and a
# failure costs only the classifier rather than the app.
_engine = None
_engine_lock = threading.Lock()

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
    global _engine
    if _engine is None:
        with _engine_lock:
            if _engine is None:
                _engine = RiskEngine()
    return _engine


#: Wall-clock budgets, in seconds. A single scan chains a connectivity
#: probe, a page fetch, an SSL handshake and optionally an LLM round trip, so
#: without a shared deadline the worst case runs past the worker timeout and
#: the visitor gets a 502 with no report at all.
SCAN_BUDGET_SECONDS = 45
BULK_BUDGET_SECONDS = 100


def scan_url(raw_input, scan_type="url", deadline=None):
    """Validate, analyse and record one URL. Returns the stored report.

    *deadline* is a time.perf_counter() value that the network layers stop
    short of, so a batch can hand each item the time that is left to it.
    """
    url = validate_url(raw_input, deadline=deadline)
    risk_result = engine().analyze_url(url, deadline=deadline)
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
    """Scan a list of URLs sequentially with per-item isolation and a budget.

    A single bad or unreachable target reports its own failure rather than
    aborting the batch, since one timeout on item 7 of 20 should not lose
    the six results already produced. The batch as a whole also has a wall
    clock limit: past it the results already obtained are returned with the
    remainder reported as not attempted, rather than the request running on
    until the worker is killed and nothing comes back.
    """
    urls = validate_url_list(raw_list)
    started = time.perf_counter()
    results, skipped = [], 0
    for url in urls:
        remaining = BULK_BUDGET_SECONDS - (time.perf_counter() - started)
        if remaining <= 5:
            skipped = len(urls) - len(results)
            break
        try:
            results.append({"input": url, "ok": True,
                            "report": scan_url(url, scan_type="bulk",
                                               deadline=time.perf_counter() + remaining)})
        except Exception as exc:
            logger.warning("[ScanService] Bulk item failed for %s: %s", url, exc)
            results.append({"input": url, "ok": False, "error": str(exc)[:200]})

    completed = sum(1 for r in results if r["ok"])
    out = {
        "requested": len(urls),
        "completed": completed,
        "failed": len(results) - completed,
        "not_attempted": skipped,
        "elapsed_ms": round((time.perf_counter() - started) * 1000),
        "results": results,
    }
    if skipped:
        out["note"] = (f"Stopped after {BULK_BUDGET_SECONDS}s to keep the request "
                       f"inside the server's time limit; {skipped} URL(s) were not scanned.")
    return out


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
