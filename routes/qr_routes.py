"""QR code phishing analyser: upload an image, get the decoded destination.

The picture is decoded locally and the payload is reported as text. Nothing
inside the code is opened, rendered or followed by this route - the whole
point of checking a QR code before scanning it with a phone is to see the
address the printed code is really asking for.
"""

import logging

from flask import Blueprint, render_template, request

from config import Config
from rate_limits import SCAN_LIMIT, limiter
from services.scan_service import scan_qr
from utils.validators import ValidationError, sniff_image_type, validate_upload

logger = logging.getLogger(__name__)

qr_bp = Blueprint("qr", __name__)

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}


def _form_limits():
    """The ceiling shown on the form is the ceiling the validator enforces."""
    return {"image_kb": Config.QR_MAX_UPLOAD_BYTES // 1024}


@qr_bp.route("/qr")
def qr_page():
    return render_template("qr.html", **_form_limits())


@qr_bp.route("/qr", methods=["POST"])
@limiter.limit(SCAN_LIMIT)
def qr_analyze():
    uploaded = request.files.get("qr_image")
    try:
        image_bytes, name = validate_upload(uploaded, IMAGE_EXTENSIONS,
                                           Config.QR_MAX_UPLOAD_BYTES, field="image")
        # The extension whitelist is not evidence of type: sniff the content
        # before handing the bytes to the decoder.
        sniff_image_type(image_bytes)
        report = scan_qr(image_bytes, display_name=name)
    except ValidationError as exc:
        return render_template("qr.html", error=str(exc), **_form_limits())
    except Exception:
        logger.exception("[QR] analysis failed")
        return render_template("qr.html",
                               error="This image could not be decoded. Please try again.",
                               **_form_limits())

    return render_template("qr_result.html", report=report, filename=name)
