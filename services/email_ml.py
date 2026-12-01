"""Load and query the email *content* classifier.

Mirrors services/phishing_ml.py deliberately: lazy process-wide load, a
feature-count guard against a stale artifact, and a neutral fallback instead
of an exception, so a missing or mismatched model degrades the verdict rather
than failing the scan.

Why this signal is weighted the way it is
-----------------------------------------
The corpus this model came from is Enron prose versus a mixed bag of lure
text, and model/train_email_model.py measured the consequence: the variant
with the best in-corpus score transfers almost perfectly inside its own corpus
and badly outside it, while the deployed structural variant is the one that
does least damage on realistic mail. Both tables are rewritten to
model/email_metrics.json on every training run, so quote them from there - this
docstring will not keep up, and neither does the model. What has not changed
across every retrain is the direction: content style is a *weak corroborating*
signal here, never a verdict-maker.

Every caller must therefore:

* never let this alone reach the phishing band,
* require an independent evidence family before scoring it at all, and
* damp it when the message carries real assurance (an authenticated sender),

which is what services/email_service.py does.

An unavailable model contributes nothing at all, which is honest; it must not
contribute a neutral 50% the way the URL scorer does, because half the corpus
prior would silently inflate every verdict.
"""

import logging
import os
import threading

import joblib

from utils.email_features import (
    EMAIL_FEATURE_NAMES,
    extract_email_features,
    normalise_text,
)

logger = logging.getLogger(__name__)

_CACHED = None
_LOAD_TRIED = False
_LOCK = threading.Lock()

#: model/train_email_model.py drops corpus rows shorter than this, so the
#: fitted model has never seen a message this thin. Scoring one anyway asks it
#: to extrapolate from a handful of words, which is where a style classifier
#: is least trustworthy.
MIN_CHARS = 80

_DEFAULT_PATH = os.path.join(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "model")),
    "email_content_model.pkl")


def ensure_model(path: str = None) -> bool:
    """Load the artifact once, lazily. True when it is usable."""
    global _CACHED, _LOAD_TRIED
    if _CACHED is not None:
        return True
    with _LOCK:
        if _CACHED is not None or _LOAD_TRIED:
            return _CACHED is not None
        _LOAD_TRIED = True
        try:
            bundle = joblib.load(path or _DEFAULT_PATH)
        except FileNotFoundError:
            logger.error("[EmailML] %s is missing - content scoring is disabled and "
                         "email verdicts rest on the rule layer alone.", path or _DEFAULT_PATH)
            return False
        except Exception as exc:
            logger.error("[EmailML] Could not load %s: %s", path, exc)
            return False

        model = bundle.get("model") if isinstance(bundle, dict) else bundle
        if model is None:
            logger.error("[EmailML] %s has no 'model' entry; content scoring disabled.", path)
            return False

        expected = len(EMAIL_FEATURE_NAMES)
        actual = getattr(model, "n_features_in_", None)
        if actual is not None and actual != expected:
            logger.error(
                "[EmailML] %s expects %d features but utils/email_features.py produces %d - "
                "the artifact is out of sync. Content scoring disabled; re-run "
                "model/train_email_model.py.", path, actual, expected)
            return False

        _CACHED = bundle
        logger.info("[EmailML] Content model loaded (%d features, variant=%s).",
                    expected, bundle.get("variant", "unknown") if isinstance(bundle, dict) else "-")
        return True


def model_available() -> bool:
    return _CACHED is not None


def _feature_importance():
    if not isinstance(_CACHED, dict):
        return {}
    model = _CACHED.get("model")
    try:
        return dict(zip(EMAIL_FEATURE_NAMES, (float(x) for x in model.feature_importances_)))
    except Exception:
        return {}


def predict(text: str) -> dict:
    """P(phishing) from message text.

    Normalisation is applied here rather than by the caller, because it is part
    of the model: train and inference must clean the text identically or the
    score measures a preprocessing difference instead of the writing.

    Returns {"available": False, ...} rather than a fabricated score when the
    artifact is not loaded, so the caller can leave the evidence family out
    entirely instead of adding a made-up number.
    """
    if not ensure_model():
        return {"available": False, "risk_prob": None, "reason": "model not loaded"}
    model = _CACHED.get("model") if isinstance(_CACHED, dict) else _CACHED
    norm = normalise_text(text)
    if len(norm) < MIN_CHARS:
        return {"available": False, "risk_prob": None, "reason": "text too short",
                "chars": len(norm)}
    try:
        features = extract_email_features(norm)
        prob = float(model.predict_proba([features])[0][1])
    except Exception as exc:
        logger.error("[EmailML] Prediction failed: %s", exc)
        return {"available": False, "risk_prob": None, "error": "prediction failed"}

    out = {"available": True, "risk_prob": round(prob, 4), "risk_score": round(prob * 100, 1)}
    # Which message properties carried the prediction, largest first. Global
    # importances, not per-message attributions: gradient boosting's local
    # contributions are available, but for a weak corroborating signal the
    # reader needs to know what the model generally keys on, and the label
    # below must not overclaim what a single score means.
    importance = _feature_importance()
    if importance:
        values = dict(zip(EMAIL_FEATURE_NAMES, features))
        out["drivers"] = [
            {"feature": name, "importance": round(imp, 4), "observed": values.get(name)}
            for name, imp in sorted(importance.items(), key=lambda kv: -kv[1])
            if values.get(name)
        ][:8]
    return out


def score_message(subject: str, body: str) -> dict:
    """Score the way the corpus was scored: subject line, then body text.

    The concatenation format is a property of the training set, so it lives
    with the model rather than at each call site, where a future caller could
    silently feed it a different shape.
    """
    return predict(f"{subject or ''}\n{body or ''}")
