"""QR code analysis: decode, classify the payload, then scan the destination.

The image is decoded locally with OpenCV. Nothing about the payload is
followed automatically: a decoded URL is reported as text, and only handed
to the detection engine when the caller asks for a scan. That matters
because the whole point of a phishing QR code is that a phone opens the
destination without the reader ever seeing the address.

Payloads that are not URLs (Wi-Fi credentials, contact cards, pre-filled
SMS) are described rather than invented: the report states which format it
recognised and shows the decoded text with any secret truncated.
"""

import logging
import re
from urllib.parse import urlparse

import cv2
import numpy as np

from services.explain_service import assemble, describe_url
from services.phishing_ml import PhishingML
from services.risk_engine import severity_for
from utils.ssrf_guard import safe_get
from utils.validators import ValidationError, validate_url

logger = logging.getLogger(__name__)

MAX_PAYLOAD_CHARS = 2048
EXPANSION_TIMEOUT_MS = 8000

#: Decoded pixel ceiling for one upload, read from the file header before
#: anything is decoded. A QR image is only ever reduced to a few thousand
#: pixels of detail, but a compressed file a fraction of the upload limit
#: can describe a canvas of tens of gigabytes - and the four render passes
#: below each hold their own copy of it. On a free instance with a few
#: hundred megabytes of RAM that is an out-of-memory kill, not an error
#: page, so the size is checked where it costs nothing: the header.
MAX_PIXELS = 4_000_000

#: OpenCV's whole-image downscale factors, biggest first.
_REDUCED_FLAGS = [(8, cv2.IMREAD_REDUCED_COLOR_8), (4, cv2.IMREAD_REDUCED_COLOR_4),
                  (2, cv2.IMREAD_REDUCED_COLOR_2)]


def _le(data, start, length):
    return int.from_bytes(data[start:start + length], "little")


def _be(data, start, length):
    return int.from_bytes(data[start:start + length], "big")


def _declared_size(payload: bytes):
    """(width, height) from the file header of the four accepted formats.

    Parsing the header instead of decoding is the point: the cost of reading
    eight bytes is independent of how large the image claims to be.
    """
    try:
        if payload[:8] == b"\x89PNG\r\n\x1a\n" and len(payload) >= 24:
            return _be(payload, 16, 4), _be(payload, 20, 4)
        if payload[:2] == b"BM" and len(payload) >= 26:
            return _le(payload, 18, 4), abs(_le(payload, 22, 4))
        if payload[:4] == b"RIFF" and payload[8:12] == b"WEBP":
            fourcc = payload[12:16]
            if fourcc == b"VP8X" and len(payload) >= 30:
                return 1 + _le(payload, 24, 3), 1 + _le(payload, 27, 3)
            if fourcc == b"VP8L" and len(payload) >= 25:
                bits = _le(payload, 21, 4)
                return 1 + (bits & 0x3FFF), 1 + ((bits >> 14) & 0x3FFF)
            if fourcc == b"VP8 " and len(payload) >= 30:
                return _le(payload, 26, 2) & 0x3FFF, _le(payload, 28, 2) & 0x3FFF
        if payload[:2] == b"\xff\xd8":
            # JPEG: the size lives in a Start-Of-Frame marker, which has to
            # be found by walking the segment chain.
            i, end = 2, len(payload)
            while i + 9 < end:
                if payload[i] != 0xFF:
                    i += 1
                    continue
                marker = payload[i + 1]
                if marker in (0x01, 0xD8) or 0xD0 <= marker <= 0xD7:
                    i += 2
                    continue
                if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                    return _be(payload, i + 7, 2), _be(payload, i + 5, 2)
                i += 2 + _be(payload, i + 2, 2)
    except (IndexError, ValueError):
        return None
    return None


def _read_flag(width, height):
    """Pick a decode flag that keeps the pixel count under MAX_PIXELS.

    Returns None when the image is so large that even OpenCV's smallest
    whole-image factor stays over the limit.
    """
    pixels = width * height
    if pixels <= MAX_PIXELS:
        return cv2.IMREAD_COLOR
    for factor, flag in _REDUCED_FLAGS:
        if pixels / (factor * factor) <= MAX_PIXELS:
            return flag
    return None

#: Recognised non-URL payload shapes, with what each one does to a device.
PAYLOAD_KINDS = [
    (re.compile(r"^WIFI:", re.I), "wifi-config",
     "Wi-Fi network configuration. Scanning it can join the named network and store its "
     "credentials in the device profile."),
    (re.compile(r"^(BEGIN:VCARD|MECARD:)", re.I), "contact-card",
     "A contact entry to be added to the address book. Used to plant a support number that "
     "later answers as the bank or service it names."),
    (re.compile(r"^(SMSTO|MAILTO|sms|mailto):", re.I), "prefilled-message",
     "A pre-filled SMS or email, sometimes to a premium-rate or attacker-controlled number."),
    (re.compile(r"^((geo|market|tel|callto|facetime|whatsapp):)", re.I), "device-action",
     "An instruction to open a device function (map, dialer, app store) rather than a web page."),
    (re.compile(r"^(upi://|pay:|btc:|bcheme|ethereum:)", re.I), "payment-request",
     "A payment request. Authorising it moves money; it is shown here and never acted upon."),
    (re.compile(r"^(intent://|javascript:|data:|file:|jar:)", re.I), "non-web-scheme",
     "A platform-specific or local scheme. These can load content outside the browser's "
     "address bar and are a known Android intent-redirection vector."),
]


def _attempt(detector, image) -> list:
    """Decode one image variant, returning the payload strings found."""
    try:
        ok, texts, _points, _straight = detector.detectAndDecodeMulti(image)
    except cv2.error:
        return []
    if not ok:
        return []
    return [t for t in texts if t]


def decode_bytes(payload: bytes) -> dict:
    """Find every QR code in an image. Returns codes plus what is known about the image.

    Several passes because a photographed or cropped code regularly defeats a
    single decode attempt: the version may be too small, the contrast too
    flat, or the quiet zone missing. A decoder that gives up after one try
    reports "no QR found" for codes that are plainly there, which is the most
    dangerous possible answer for this feature.
    """
    buffer = np.frombuffer(payload, dtype=np.uint8)
    declared = _declared_size(payload)
    if declared is None:
        raise ValidationError("The image size could not be read from its header, so it was "
                              "not decoded.")
    width, height = declared
    if width <= 0 or height <= 0:
        raise ValidationError("That file describes an image with no dimensions.")
    flag = _read_flag(width, height)
    if flag is None:
        raise ValidationError(
            f"That image is {width} x {height} pixels, far beyond the "
            f"{MAX_PIXELS // 1_000_000} megapixel limit this scanner decodes. "
            "Crop it to the code and upload the smaller picture.")
    image = cv2.imdecode(buffer, flag)
    if image is None:
        raise ValidationError("That file could not be read as an image. Upload a PNG, JPEG or "
                              "WebP picture of the QR code.")

    height, width = image.shape[:2]
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    _, thresholded = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)

    def pad(img):
        """Add a quiet zone. A code cropped tight to its edge can fail to
        detect purely because the finder patterns touch the border."""
        return cv2.copyMakeBorder(img, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=(255, 255, 255))

    # Nearest-neighbour rather than cubic: smoothing merges module edges,
    # which is exactly the detail a small code depends on. Ordering matters
    # for latency on a shared CPU - the enlarged pass is the one that decodes
    # most cropped or low-version codes, so it runs first.
    variants = []
    if max(width, height) < 1200:
        factor = max(2, min(6, 1400 // max(width, height)))
        variants.append((f"nearest-{factor}x", pad(cv2.resize(
            image, (width * factor, height * factor), interpolation=cv2.INTER_NEAREST))))
    variants.append(("padded", pad(image)))
    variants.append(("thresholded", pad(cv2.cvtColor(thresholded, cv2.COLOR_GRAY2BGR))))
    variants.append(("original", image))

    # The Aruco-based reader is tried first: it decodes several code styles
    # the classic implementation returns nothing for, including ones with an
    # IP-literal payload. Both are kept because neither is uniformly better.
    detectors = [("aruco", cv2.QRCodeDetectorAruco()), ("classic", cv2.QRCodeDetector())]

    codes, passes = [], []
    for name, variant_image in variants:
        for detector_name, detector in detectors:
            found = _attempt(detector, variant_image)
            if found:
                passes.append(f"{name}/{detector_name}")
                codes.extend(text for text in found if text not in codes)
                break

    return {
        "codes": codes,
        "image": {"width_px": int(width), "height_px": int(height),
                  "bytes": len(payload), "passes": passes},
    }


def classify_payload(text: str) -> dict:
    """Identify what a decoded string asks the device to do."""
    trimmed = (text or "").strip()
    for pattern, kind, meaning in PAYLOAD_KINDS:
        if pattern.match(trimmed):
            return {"kind": kind, "meaning": meaning, "raw": trimmed[:MAX_PAYLOAD_CHARS]}

    candidate = trimmed if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", trimmed) else ("http://" + trimmed
                                                                                   if re.match(r"^(www\.|[\w.-]+\.[a-z]{2,})(/|$)", trimmed)
                                                                                   else trimmed)
    parsed = urlparse(candidate)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return {"kind": "url", "meaning": "A web address.", "raw": trimmed[:MAX_PAYLOAD_CHARS],
                "url": candidate}
    if not parsed.scheme:
        return {"kind": "text", "meaning": "Plain text, not a link or device instruction.",
                "raw": trimmed[:MAX_PAYLOAD_CHARS]}
    return {"kind": "other-scheme", "meaning": f"Uses the '{parsed.scheme}:' scheme, which this "
            "scanner does not resolve.", "raw": trimmed[:MAX_PAYLOAD_CHARS], "scheme": parsed.scheme}


def expand_shortener(url: str) -> dict:
    """Resolve a known shortener to its destination through the SSRF guard.

    Only the response chain is read; no page body is kept. Shortened codes are
    the common case for QR lures because they hide the address from anyone
    inspecting the printed code.
    """
    from utils.feature_extractor import URL_SHORTENERS

    host = (urlparse(url).hostname or "").lower()
    if host not in URL_SHORTENERS:
        return {"expanded": False, "reason": "not a known shortener"}
    attempt = safe_get(url, timeout=EXPANSION_TIMEOUT_MS / 1000, max_bytes=2048)
    if attempt["blocked_reason"]:
        return {"expanded": False, "blocked": True, "reason": attempt["blocked_reason"]}
    if attempt["response"] is None:
        return {"expanded": False, "reason": attempt["error"] or "The shortener did not answer."}
    return {"expanded": True, "final_url": attempt["final_url"],
            "hops": len(attempt["history"]),
            "crosses_organisations": _root(urlparse(url).hostname or "") !=
                                     _root(urlparse(attempt["final_url"] or "").hostname or "")}


def _root(host: str) -> str:
    parts = (host or "").lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "").lower()


def analyse(image_bytes: bytes) -> dict:
    """Decode an uploaded image and report on every code found."""
    decoded = decode_bytes(image_bytes)
    codes = decoded["codes"]

    if not codes:
        return _no_code_result(decoded)

    analysed, findings = [], []
    worst_score, worst_destination = 0, None

    for text in codes:
        info = classify_payload(text)
        entry = {"payload": info["raw"], "kind": info["kind"], "meaning": info["meaning"]}

        if info["kind"] == "url":
            try:
                url = validate_url(info["url"])
            except ValidationError as exc:
                entry["rejected"] = str(exc)
                analysed.append(entry)
                continue
            lexical = describe_url(url)
            entry.update({
                "destination": url,
                "host": (urlparse(url).hostname or "").lower(),
                "ml_risk": round(PhishingML().predict(url)["risk_score"], 1),
                "indicators": [f["label"] for f in lexical if f["kind"] == "risk"],
                "structural_risk": structural_risk(lexical),
            })
            expansion = expand_shortener(url)
            if expansion.get("expanded"):
                entry["shortener_resolution"] = expansion
                entry["final_destination"] = expansion["final_url"]
            elif expansion.get("blocked"):
                entry["shortener_resolution"] = expansion
            findings.extend(lexical)
            if entry["structural_risk"] >= worst_score:
                worst_score, worst_destination = entry["structural_risk"], url
        else:
            entry["not_a_web_link"] = True
            findings.append({"id": f"payload-{info['kind']}", "severity": "medium",
                             "kind": "info", "label": f"Non-URL payload: {info['kind']}",
                             "detail": info["meaning"], "evidence": info["raw"][:200]})
        analysed.append(entry)

    findings.append({"id": "never-opened", "severity": "info", "kind": "assurance",
                     "label": "Destination was not opened",
                     "detail": "This report shows the decoded address as text. Nothing from the "
                               "payload was rendered, and no link was followed on your behalf.",
                     "evidence": ""})

    # Same ladder as the email and website verdicts: 70 and above is treated
    # as an active attempt, 40-69 needs a human decision, below that is
    # ordinary. Severity words come from severity_for so the tiers cannot
    # drift apart between scan types.
    if worst_destination is None:
        classification = "Not a web link"
    elif worst_score >= 70:
        classification = "Phishing"
    elif worst_score >= 40:
        classification = "Suspicious"
    else:
        classification = "Safe"

    severity = severity_for(worst_score) if worst_destination else "Unknown"
    confidence = 68.0 if worst_destination else 45.0
    reasoning = ([f"- Structural risk {worst_score}/100 from {len(findings)} observation(s)"]
                 if worst_destination else ["o No web destination inside the code(s)"])
    reasoning += [f"o {a['kind']} payload" for a in analysed]

    return {
        "report_type": "QR Code Report",
        "summary": {
            "codes_found": len(codes),
            "classification": classification,
            "risk_score": worst_score,
            "severity": severity,
            "confidence": confidence,
            "destination": worst_destination,
            "payload_kinds": sorted({a["kind"] for a in analysed}),
        },
        "reasoning": reasoning,
        "details": {"image": decoded["image"], "codes": analysed},
        "explanation": assemble(
            subject=worst_destination or analysed[0]["payload"][:120], subject_kind="qr",
            classification=classification, risk_score=worst_score, severity=severity,
            confidence=confidence, findings=findings,
            caveats=["QR payloads are displayed as text and never opened by this tool.",
                     "A code can differ from the page it eventually serves; the address above is "
                     "what this file contains, not a verdict on the site behind it."],
            coverage=["OpenCV QR decoder (4 passes)", "URL structure rules",
                      "URL classifier score", "Shortener resolution when applicable"]),
    }


def _no_code_result(decoded: dict) -> dict:
    return {
        "report_type": "QR Code Report",
        "summary": {"codes_found": 0, "classification": "No QR Code", "risk_score": 0,
                    "severity": "Unknown", "confidence": 0.0, "destination": None},
        "reasoning": ["No QR code could be decoded from this image. All four render passes "
                      "(enlarged, padded, thresholded, original) were tried with both OpenCV "
                      "readers."],
        "details": {"image": decoded["image"], "codes": []},
        "explanation": assemble(
            subject="(uploaded image)", subject_kind="qr", classification="No QR Code",
            risk_score=0, severity="Unknown", confidence=0.0,
            findings=[{"id": "no-code", "severity": "info", "kind": "info",
                       "label": "Nothing decodable in this image",
                       "detail": "Crop tightly around the code, use a brighter photo, or supply "
                                 "the original file instead of a screenshot of a screen.",
                       "evidence": ""}],
            caveats=["No payload was decoded, so nothing was analysed. This is not a clean result; "
                     "it is an absent one."],
            coverage=["OpenCV QR decoder (4 passes)"]),
    }


#: Points per structural indicator tier. A QR payload and the same URL typed
#: by hand should not disagree about what a raw IP or a lookalike domain is
#: worth, so these mirror explain_service's severity tiers.
RISK_POINTS = {"critical": 62, "high": 44, "medium": 22, "low": 8}


def structural_risk(lexical_findings: list) -> int:
    """Structural score for a decoded URL, from the rule tier per finding.

    Deliberately not the classifier probability: on a bare QR payload with no
    page context that number swings widely, and the point of a QR check is to
    read the address a printed code is really asking for. The classifier
    score is still reported beside this, and a full website scan remains one
    click away.
    """
    scored = {f["id"]: RISK_POINTS.get(f["severity"], 0)
              for f in lexical_findings if f["kind"] == "risk"}
    return min(sum(scored.values()), 100)

