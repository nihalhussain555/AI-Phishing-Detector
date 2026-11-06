"""Email phishing analyser: paste a message or upload the .eml file.

Both paths end in the same parser, so the report cannot depend on how the
message arrived. Uploads are validated by extension, size and content, read
into memory, and never written to disk - the analyser sees metadata only and
no attachment is ever opened.
"""

import logging

from flask import Blueprint, render_template, request

from config import Config
from rate_limits import SCAN_LIMIT, limiter
from services.scan_service import scan_email
from utils.validators import ValidationError, clean_text, validate_upload

logger = logging.getLogger(__name__)

email_bp = Blueprint("email", __name__)

EMAIL_EXTENSIONS = {".eml", ".txt"}
MAX_PASTE_CHARS = 300_000


@email_bp.route("/email")
def email_page():
    return render_template("email.html", **_form_limits())


def _form_limits():
    """Ceilings shown on the form, taken from the same constants the
    validator enforces so the page cannot promise more than it delivers."""
    return {"upload_kb": Config.MAX_UPLOAD_BYTES // 1024, "paste_chars": MAX_PASTE_CHARS}


@email_bp.route("/email", methods=["POST"])
@limiter.limit(SCAN_LIMIT)
def email_analyze():
    uploaded = request.files.get("message_file")
    pasted = (request.form.get("message_text") or "").strip()

    try:
        if uploaded and uploaded.filename:
            raw, name = validate_upload(uploaded, EMAIL_EXTENSIONS,
                                         Config.MAX_UPLOAD_BYTES, field="message file")
        elif pasted:
            raw, name = clean_text(pasted, field="message", limit=MAX_PASTE_CHARS,
                                   multiline=True), "(pasted message)"
        else:
            raise ValidationError("Paste the message source, or upload the .eml file.")
        report = scan_email(raw, display_name=name)
    except ValidationError as exc:
        # The user's material was rejected - say why, on the same page, and
        # keep what they typed so they do not have to paste it again.
        return render_template("email.html", error=str(exc), pasted=pasted[:5000], **_form_limits())
    except Exception:
        logger.exception("[Email] analysis failed")
        return render_template("email.html",
                               error="This message could not be analysed. Please try again.",
                               **_form_limits())

    return render_template("email_result.html", report=report)
