from flask import Blueprint, render_template, request

from rate_limits import SCAN_LIMIT, limiter
from services.scan_service import scan_url
from utils.validators import ValidationError

scan_bp = Blueprint("scan", __name__)


@scan_bp.route("/scan", methods=["POST", "GET"])
@limiter.limit(SCAN_LIMIT)
def scan_url_route():
    if request.method == "GET":
        return render_template("index.html")

    raw_input = request.form.get("url", "").strip()
    if not raw_input:
        return render_template("result.html", error="Please enter a URL.")

    try:
        report = scan_url(raw_input)
    except ValidationError as e:
        # The user's input was rejected - say exactly why, in their terms.
        return render_template("result.html", error=str(e), raw_input=raw_input)
    except Exception:
        # An internal fault - do not leak the exception text to the page.
        return render_template("result.html", error="Scan failed. Please try again.")

    summary = report["summary"]
    return render_template(
        "result.html",
        url=summary["url"],
        prediction=summary["classification"],
        risk_score=summary["risk_score"],
        severity=summary["severity"],
        confidence=summary["confidence"],
        scan_id=report.get("scan_id"),
        report=report,
    )
