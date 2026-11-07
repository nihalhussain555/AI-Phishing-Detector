"""MongoDB connection helper.

Connects to a MongoDB Atlas free-tier cluster (external, so it costs no
storage/RAM on Render's own instance). Connection is guarded so a bad
MONGO_URI or a temporary network hiccup does not crash the whole app -
routes that use the DB should catch exceptions when calling into it.

Note on how routes read this module: they import db_available and
scans_collection by value, which means a successful background reconnect
here will not retroactively rebind a route module's name. History then
stays reporting as unconfigured until the process restarts. That is an
accepted trade-off against doing a connection attempt inside every request
on a free single-CPU instance.
"""

import os
import logging
import threading
import time

from dotenv import load_dotenv
from pymongo import MongoClient
from pymongo.server_api import ServerApi
from pymongo.errors import PyMongoError

load_dotenv()

logger = logging.getLogger(__name__)

MONGO_URI = os.getenv("MONGO_URI")

client = None
db = None
scans_collection = None
db_available = False
#: True when a URI was supplied, whether or not it connected. The health
#: endpoint distinguishes "not configured" from "configured and unreachable"
#: so a misconfigured deployment is not mistaken for an optional feature.
mongo_configured = bool(MONGO_URI and MONGO_URI.strip())

_retry_lock = threading.Lock()
_retry_started = False


def _ensure_indexes(collection):
    """History is always read newest-first and filtered by verdict, so those
    are the indexes worth paying for. Idempotent and cheap; a failure here
    must never block the app from serving scans."""
    specs = [
        ([("created_at", -1)], {"name": "created_at_desc"}),
        ([("severity", 1), ("created_at", -1)], {"name": "severity_recent"}),
        ([("scan_type", 1), ("created_at", -1)], {"name": "type_recent"}),
        ([("prediction", 1)], {"name": "prediction"}),
    ]
    for keys, options in specs:
        try:
            collection.create_index(keys, background=True, **options)
        except PyMongoError as e:
            logger.warning("[MongoDB] Index %s not created: %s", options.get("name"), e)


def _expected_severity(doc):
    """Canonical severity for a stored scan, derived from what we recorded."""
    from services.risk_engine import severity_for

    if doc.get("prediction") in ("Unreachable", "Not Found", "No Real Website", "Not Scanned"):
        return "Unknown"
    score = doc.get("risk_score")
    try:
        return severity_for(float(score)) if score is not None else "Unknown"
    except (TypeError, ValueError):
        return "Unknown"


def _backfill_legacy(scans):
    """Bring pre-upgrade and early-upgrade scans onto current semantics.

    Scans stored before this work carry only prediction + risk_score, so
    severity and scan_type filters would silently miss them and the
    dashboard would under-report real history. Earlier rows also carry a
    severity computed under the old, mis-aligned thresholds ("Safe" yet
    "Medium"), which would show up as a contradiction in the UI.

    Severity is therefore recomputed from the stored score for every row and
    written only where it disagrees - idempotent, self-correcting, and never
    inventing a number we did not record.

    This walks the collection and issues one write per stale row, so it runs
    in a background thread rather than on the import path: Render restarts
    a free instance often, and a boot that spent seconds updating history
    would delay the first request and can outlive the health-check window.
    """
    try:
        reconciled = 0
        for doc in scans.find({}).limit(5000):
            expected = _expected_severity(doc)
            if doc.get("severity") == expected and doc.get("scan_type"):
                continue
            ops = {"$set": {"severity": expected, "scan_type": doc.get("scan_type") or "url"}}
            report = doc.get("report") or {}
            summary = report.get("summary") or {}
            if summary.get("severity") != expected or "confidence" not in summary:
                summary.setdefault("url", doc.get("url"))
                summary.setdefault("classification", doc.get("prediction"))
                summary.setdefault("risk_score", doc.get("risk_score"))
                summary.setdefault("confidence", None)
                summary["severity"] = expected
                ops["$set"]["report.summary"] = summary
            scans.update_one({"_id": doc["_id"]}, ops)
            reconciled += 1
        if reconciled:
            logger.info("[MongoDB] Reconciled severity/scan_type on %d scan(s).", reconciled)
    except PyMongoError as e:
        logger.warning("[MongoDB] Scan reconciliation skipped: %s", e)


def _reconcile_async(collection):
    if os.getenv("RECONCILE_HISTORY", "true").strip().lower() in ("0", "false", "no"):
        logger.info("[MongoDB] History reconciliation disabled by RECONCILE_HISTORY.")
        return
    threading.Thread(target=_backfill_legacy, args=(collection,),
                     name="mongo-reconcile", daemon=True).start()


def _open_connection():
    """Connect, ping, and publish the module-level handles. Returns True on success."""
    global client, db, scans_collection, db_available
    candidate = MongoClient(
        MONGO_URI,
        server_api=ServerApi("1"),
        serverSelectionTimeoutMS=5000,  # fail fast instead of hanging the request
        connectTimeoutMS=5000,
    )
    try:
        # Force a round trip now so a failure is logged loudly here rather
        # than surfacing on the user's first click.
        candidate.admin.command("ping")
    except PyMongoError as e:
        candidate.close()
        logger.error("[MongoDB] Failed to connect: %s", e)
        return False
    client = candidate
    db = candidate["phishing_detector"]
    scans_collection = db["scans"]
    db_available = True
    logger.info("[MongoDB] Connected successfully.")
    _ensure_indexes(scans_collection)
    _reconcile_async(scans_collection)
    return True


def _retry_worker(attempts, delay):
    global _retry_started
    for attempt in range(1, attempts + 1):
        time.sleep(delay)
        try:
            if _open_connection():
                logger.info("[MongoDB] Reconnected on background attempt %d.", attempt)
                break
        except Exception as exc:  # never let a retry kill the process
            logger.warning("[MongoDB] Background attempt %d failed: %s", attempt, exc)
    else:
        logger.error("[MongoDB] Giving up on background reconnect; history stays disabled "
                     "until the next process start.")
    with _retry_lock:
        _retry_started = False


def _bootstrap(delay=20, attempts=6):
    """Connect once here, retry out of band if that failed.

    A failed first connect must not cost the deployment its history for the
    rest of the instance's life: Atlas free clusters pause and network
    start-up races are routine, and both heal within a minute or two.
    """
    if not mongo_configured:
        logger.warning(
            "[MongoDB] MONGO_URI is not set. Scan history / dashboard features "
            "will be disabled until it is configured."
        )
        return
    if _open_connection():
        return
    with _retry_lock:
        if _retry_started:
            return
        threading.Thread(target=_retry_worker, args=(attempts, delay),
                         name="mongo-retry", daemon=True).start()


_bootstrap()
