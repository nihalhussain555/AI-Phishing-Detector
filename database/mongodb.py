"""MongoDB connection helper.

Connects to a MongoDB Atlas free-tier cluster (external, so it costs no
storage/RAM on Render's own instance). Connection is guarded so a bad
MONGO_URI or a temporary network hiccup does not crash the whole app -
routes that use the DB should catch exceptions when calling into it.
"""

import os
import logging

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


if not MONGO_URI:
    logger.warning(
        "[MongoDB] MONGO_URI is not set. Scan history / dashboard features "
        "will be disabled until it is configured."
    )
else:
    try:
        client = MongoClient(
            MONGO_URI,
            server_api=ServerApi("1"),
            serverSelectionTimeoutMS=5000,  # fail fast instead of hanging the request
            connectTimeoutMS=5000,
        )
        # Force a round trip now so startup fails loudly in logs (but not
        # by crashing the process) rather than on the user's first click.
        client.admin.command("ping")
        db = client["phishing_detector"]
        scans_collection = db["scans"]
        db_available = True
        logger.info("[MongoDB] Connected successfully.")
        _ensure_indexes(scans_collection)
        _backfill_legacy(scans_collection)
    except PyMongoError as e:
        logger.error("[MongoDB] Failed to connect: %s", e)
        client = None
        db = None
        scans_collection = None
        db_available = False
