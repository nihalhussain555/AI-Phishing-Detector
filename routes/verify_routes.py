"""Fact-checking route: a claim in, a source-backed verdict out.

The pipeline behind this is the most expensive thing the app does - a web
search, several article fetches, a text-similarity ranking and an optional
LLM round trip - so it is rate limited in line with that cost and its input
is length-capped before any of it runs.
"""

import logging
import threading

from flask import Blueprint, render_template, request

from rate_limits import VERIFY_LIMIT, limiter
from services.report_generator import ReportGenerator
from utils.validators import ValidationError, clean_text

logger = logging.getLogger(__name__)

verify_bp = Blueprint("verify", __name__)

#: A verification is worth its length in search relevance, and an arbitrarily
#: long claim would be echoed into the LLM prompt verbatim.
MAX_CLAIM_CHARS = 600

_service = None
_service_lock = threading.Lock()


def _verifier():
    """Build the pipeline on first use, not at import.

    Constructing it wires up four HTTP session objects and the Groq client,
    and an import-time failure there would take the whole app down with it.
    The lock matters because the deployed process serves requests on
    threads.
    """
    global _service
    if _service is None:
        with _service_lock:
            if _service is None:
                from services.news_verification import NewsVerificationService
                _service = NewsVerificationService()
    return _service


@verify_bp.route("/verify", methods=["GET", "POST"])
@limiter.limit(VERIFY_LIMIT)
def verify_claim():
    if request.method == "GET":
        return render_template("verify.html")

    try:
        claim = clean_text(request.form.get("claim"), field="claim",
                           limit=MAX_CLAIM_CHARS)
    except ValidationError as exc:
        return render_template("verify.html", error=str(exc),
                               max_chars=MAX_CLAIM_CHARS), 400

    try:
        verification_result = _verifier().verify_claim(claim)
    except Exception:
        # The exception text stays in the log: it can contain a URL we
        # fetched or a provider's error payload, neither of which belongs on
        # the page.
        logger.exception("[Verify] verification failed")
        return render_template(
            "verify.html",
            error="Verification did not complete. Please try again shortly.",
            claim=claim[:MAX_CLAIM_CHARS], max_chars=MAX_CLAIM_CHARS), 502

    report = ReportGenerator.generate_news_report(claim, verification_result)
    return render_template("verify_result.html", report=report, claim=claim)
