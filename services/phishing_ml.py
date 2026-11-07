import os
import logging
import threading
import joblib

from utils.feature_extractor import extract_features, FEATURE_NAMES

logger = logging.getLogger(__name__)

#: Loaded once per process and shared. Constructing a RiskEngine is cheap
#: because of this: the model never reloads per request, which matters on
#: Render's free tier where RAM is the binding constraint.
_CACHED_MODEL = None
_LOAD_TRIED = False
_MODEL_LOCK = threading.Lock()

_DEFAULT_PATH = os.path.join(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "model")),
    "phishing_model.pkl")


def model_available() -> bool:
    return _CACHED_MODEL is not None


def ensure_model(model_path: str = None) -> bool:
    """Load the classifier once, lazily. True when it is usable.

    Lazy on purpose: importing xgboost and unpickling the model cost a
    couple of seconds and real memory, and doing that at import time makes
    every cold start slower and a missing artifact fatal to the whole
    process. A load failure is remembered so a broken deployment does not
    retry on every request; the app still serves scans from the rule layer.
    """
    global _CACHED_MODEL, _LOAD_TRIED
    if _CACHED_MODEL is not None:
        return True
    with _MODEL_LOCK:
        if _CACHED_MODEL is not None or _LOAD_TRIED:
            return _CACHED_MODEL is not None
        _LOAD_TRIED = True
        path = model_path or _DEFAULT_PATH
        try:
            model = joblib.load(path)
        except FileNotFoundError:
            logger.error("[PhishingML] %s is missing - the classifier is disabled "
                         "and verdicts rest on the rule layer alone.", path)
            return False
        except Exception as exc:
            logger.error("[PhishingML] Could not load %s: %s", path, exc)
            return False

        expected = len(FEATURE_NAMES)
        actual = getattr(model, "n_features_in_", None)
        if actual is not None and actual != expected:
            logger.error(
                "[PhishingML] %s expects %d input features but the extractor "
                "produces %d - the artifact is out of sync with "
                "utils/feature_extractor.py. Classifier disabled; re-run "
                "model/train_model.py to retrain.", path, actual, expected)
            return False

        _CACHED_MODEL = model
        logger.info("[PhishingML] Model loaded (%d features).", expected)
        return True


def get_model():
    """The loaded model, or None when the classifier is unavailable."""
    return _CACHED_MODEL


class PhishingML:
    """Scores URLs for phishing risk with the trained XGBoost model.

    The model is trained on purely lexical/structural URL features (see
    utils/feature_extractor.py) - the exact same function is used here at
    inference time, so there's no train/serve skew. No network calls are
    made, so this works instantly even for unreachable sites and stays
    light enough for Render's free tier.
    """

    def __init__(self, model_path: str = None):
        self._path = model_path or _DEFAULT_PATH

    def feature_contributions(self, url: str) -> list:
        """Which URL properties actually moved this particular prediction.

        Uses the model's own additive feature attributions (the same values
        XGBoost uses internally to split a prediction across its trees), so
        the explanation reports the classifier's real behaviour instead of a
        hand-written guess about it. Values are log-odds, not percentages -
        callers report direction and relative size, never "X% of the score".

        Returns [] if attribution is unavailable for any reason; the
        explanation layer then falls back to the observable rules alone,
        which is a degraded explanation but never a false one.
        """
        model = get_model() if ensure_model(self._path) else None
        if model is None:
            return []
        try:
            import xgboost

            features = extract_features(url)
            matrix = xgboost.DMatrix([features])
            matrix.feature_names = list(FEATURE_NAMES)
            contribs = model.get_booster().predict(matrix, pred_contribs=True)
            raw = contribs[0][:-1]  # final column is the base value
            ranked = sorted(
                (
                    {"feature": name, "value": float(val), "feature_value": val0}
                    for name, val, val0 in zip(FEATURE_NAMES, raw, features)
                ),
                key=lambda e: -abs(e["value"]),
            )
            return [e for e in ranked if abs(e["value"]) >= 0.05][:10]
        except Exception as e:
            logger.warning("[PhishingML] Feature attribution unavailable: %s", e)
            return []

    def predict(self, url: str) -> dict:
        """Predict phishing risk for a single URL.

        Returns
        -------
        dict
            {"risk_score": <float>} where the score is a percentage (0-100)
            representing the model's confidence that the URL is phishing.
            Falls back to a neutral 50% (and logs the real error) rather
            than crashing the whole scan if something goes wrong here.
        """
        if not ensure_model(self._path):
            return {"risk_score": 50.0, "error": "classifier unavailable"}
        model = get_model()
        if model is None:
            return {"risk_score": 50.0, "error": "classifier unavailable"}
        try:
            features = extract_features(url)
            prob = model.predict_proba([features])[0]
            # Class 1 = "phishing" (LabelEncoder sorts alphabetically:
            # legitimate=0, phishing=1 - verified at training time).
            risk_score = float(prob[1] * 100)
            return {"risk_score": risk_score}
        except Exception as e:
            logger.error("[PhishingML] Prediction failed for %s: %s", url, e)
            return {"risk_score": 50.0, "error": "prediction failed"}