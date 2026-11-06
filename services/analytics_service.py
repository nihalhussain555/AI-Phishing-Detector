"""Aggregations over the scan history, for the dashboard and /api/stats.

Every number here is computed from stored scans. Nothing is synthesised to
fill a gap: when there is no data the response says so explicitly with a
zero, and the UI is responsible for showing "not enough data yet" rather
than drawing an invented chart.
"""

from datetime import datetime, timedelta, timezone

SEVERITIES = ("Low", "Medium", "High", "Critical")
PHISHING_PREDICTIONS = ("Phishing", "Dangerous")
#: Verdicts that record a completed scan which produced nothing to judge:
#: an unreachable site, a parked domain, an image with no code in it. They
#: are counted separately so a dashboard rate never implies they were clear.
INCONCLUSIVE_PREDICTIONS = ("Unreachable", "Not Found", "No Real Website", "Not Scanned",
                            "No QR Code", "Not a web link")


def summary(collection, days=14):
    """Totals, severity mix, daily activity and top indicators."""
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)

    total = collection.count_documents({})
    if total == 0:
        return _empty(now, days)

    phishing = collection.count_documents({"prediction": {"$in": list(PHISHING_PREDICTIONS)}})
    suspicious = collection.count_documents({"prediction": "Suspicious"})
    safe = collection.count_documents({"prediction": "Safe"})
    not_scanned = collection.count_documents(
        {"prediction": {"$in": list(INCONCLUSIVE_PREDICTIONS)}})

    severity_mix = {s: collection.count_documents({"severity": s}) for s in SEVERITIES}
    by_type = {}
    for scan_type in ("url", "email", "qr", "website", "bulk"):
        by_type[scan_type] = collection.count_documents({"scan_type": scan_type})

    return {
        "generated_at": now.isoformat(),
        "window_days": days,
        "totals": {
            "scans": total,
            "phishing": phishing,
            "suspicious": suspicious,
            "safe": safe,
            "inconclusive": not_scanned,
            "detection_rate": round((phishing + suspicious) / total * 100, 1),
            "phishing_rate": round(phishing / total * 100, 1),
        },
        "severity_distribution": severity_mix,
        "scan_types": by_type,
        "daily_activity": _daily_activity(collection, since, now),
        "top_indicators": _top_indicators(collection),
        "recent_alerts": _recent_alerts(collection),
        "most_targeted_domains": _most_targeted(collection),
        "database_connected": True,
    }


def _empty(now, days):
    return {
        "generated_at": now.isoformat(),
        "window_days": days,
        "totals": {"scans": 0, "phishing": 0, "suspicious": 0, "safe": 0,
                   "inconclusive": 0, "detection_rate": 0, "phishing_rate": 0},
        "severity_distribution": {s: 0 for s in SEVERITIES},
        "scan_types": {t: 0 for t in ("url", "email", "qr", "website", "bulk")},
        "daily_activity": [],
        "top_indicators": [],
        "recent_alerts": [],
        "most_targeted_domains": [],
        "database_connected": True,
    }


def _daily_activity(collection, since, now):
    """Per-day counts across the window, with zero days included so a chart
    shows the gap instead of implying continuous activity."""
    pipeline = [
        {"$match": {"created_at": {"$gte": since}}},
        {"$group": {
            "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$created_at"}},
            "scans": {"$sum": 1},
            "threats": {"$sum": {"$cond": [
                {"$in": ["$prediction", list(PHISHING_PREDICTIONS) + ["Suspicious"]]}, 1, 0]}}}},
        {"$sort": {"_id": 1}},
    ]
    try:
        rows = {r["_id"]: r for r in collection.aggregate(pipeline)}
    except Exception:
        return []

    out = []
    day = since.date()
    while day <= now.date():
        key = day.isoformat()
        row = rows.get(key)
        out.append({"date": key, "scans": row["scans"] if row else 0,
                    "threats": row["threats"] if row else 0})
        day += timedelta(days=1)
    return out


INDICATOR_MAP = [
    ("ML Model Risk Score", "ML model flagged URL structure"),
    ("Trust Analyzer Risk Score", "Page-level trust factors"),
    ("No HTTPS", "No HTTPS encryption"),
    ("Invalid SSL", "SSL certificate problem"),
    ("login form on insecure", "Credential form without HTTPS"),
    ("Password form submits to a different domain", "Credential form posts to another domain"),
    ("parked", "Parked or placeholder domain"),
    ("does not resolve", "Domain does not resolve"),
    ("Internal/private", "Internal address refused (not scanned)"),
    ("Shortened", "Shortened URL"),
    ("Lookalike", "Lookalike/typosquatted brand domain"),
    ("Suspicious keywords", "Phishing-style wording"),
]


def _top_indicators(collection, limit=6):
    """Count which reasoning lines actually fired across stored reports.

    Derived from real recorded reasoning, so the dashboard reflects what the
    engine flagged rather than a fixed list of guesses.
    """
    counts = {}
    try:
        cursor = collection.find({"report.reasoning": {"$exists": True}},
                                 {"report.reasoning": 1}).sort("created_at", -1).limit(800)
        for doc in cursor:
            for line in (doc.get("report") or {}).get("reasoning", []):
                if not isinstance(line, str):
                    continue
                for needle, label in INDICATOR_MAP:
                    if needle.lower() in line.lower():
                        counts[label] = counts.get(label, 0) + 1
                        break
    except Exception:
        return []
    return [{"indicator": k, "count": v}
            for k, v in sorted(counts.items(), key=lambda x: -x[1])[:limit]]


def _recent_alerts(collection, limit=8):
    try:
        cursor = (collection
                  .find({"severity": {"$in": ["High", "Critical"]}},
                        {"report": 0})
                  .sort("created_at", -1).limit(limit))
        return [{
            "id": str(d["_id"]),
            "url": d.get("url"),
            "prediction": d.get("prediction"),
            "severity": d.get("severity"),
            "risk_score": d.get("risk_score"),
            "scan_type": d.get("scan_type", "url"),
            "created_at": d["created_at"].isoformat() if d.get("created_at") else None,
        } for d in cursor]
    except Exception:
        return []


def _most_targeted(collection, limit=5):
    """Most frequently scanned registrable hosts, with their worst verdict."""
    try:
        cursor = collection.find({}, {"url": 1, "prediction": 1}).sort("created_at", -1).limit(1000)
        buckets = {}
        for d in cursor:
            host = _host_of(d.get("url") or "")
            if not host:
                continue
            b = buckets.setdefault(host, {"domain": host, "scans": 0, "threats": 0})
            b["scans"] += 1
            if d.get("prediction") in PHISHING_PREDICTIONS + ("Suspicious",):
                b["threats"] += 1
        ranked = sorted(buckets.values(), key=lambda x: (-x["scans"], -x["threats"]))[:limit]
        for r in ranked:
            r["threat_rate"] = round(r["threats"] / r["scans"] * 100, 1) if r["scans"] else 0
        return ranked
    except Exception:
        return []


def _host_of(url):
    from urllib.parse import urlparse
    try:
        return (urlparse(url).hostname or "").lower().lstrip("www.") if url else ""
    except Exception:
        return ""
