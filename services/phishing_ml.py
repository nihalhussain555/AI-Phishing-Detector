import os
import logging
import threading
import joblib

from utils.feature_extractor import extract_features, FEATURE_NAMES

logger = logging.getLogger(__name__)

# Loaded once per process and shared. Constructing a RiskEngine is cheap
# because of this: the model never reloads per request, which matters on
# Render's free tier where RAM is the binding constraint.
_CACHED_MODEL = None
_MODEL_LOCK = threading.Lock()
model_ready = False


def _load_model(model_path: str):
    global _CACHED_MODEL, model_ready
    if _CACHED_MODEL is not None:
        return _CACHED_MODEL
    with _MODEL_LOCK:
        if _CACHED_MODEL is not None:
            return _CACHED_MODEL
        model = joblib.load(model_path)
        expected = len(FEATURE_NAMES)
        actual = getattr(model, "n_features_in_", None)
        if actual is not None and actual != expected:
            raise ValueError(
                f"phishing_model.pkl expects {actual} input features, but "
                f"the current feature extractor produces {expected}. "
                "The model file is out of sync with utils/feature_extractor.py - "
                "re-run model/train_model.py to retrain, or replace "
                "model/phishing_model.pkl with the matching version."
            )
        _CACHED_MODEL = model
        model_ready = True
        logger.info("[PhishingML] Model loaded (%d features).", expected)
        return _CACHED_MODEL


class PhishingML:
    """Loads the trained XGBoost model and scores URLs for phishing risk.

    The model is trained on purely lexical/structural URL features (see
    utils/feature_extractor.py) - the exact same function is used here at
    inference time, so there's no train/serve skew. No network calls are
    made, so this works instantly even for unreachable sites and stays
    light enough for Render's free tier.
    """

    def __init__(self, model_path: str = None):
        if model_path is None:
            base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "model"))
            model_path = os.path.join(base_dir, "phishing_model.pkl")
        self.model = _load_model(model_path)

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
        try:
            import xgboost

            features = extract_features(url)
            matrix = xgboost.DMatrix([features])
            matrix.feature_names = list(FEATURE_NAMES)
            contribs = self.model.get_booster().predict(matrix, pred_contribs=True)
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
        try:
            features = extract_features(url)
            prob = self.model.predict_proba([features])[0]
            # Class 1 = "phishing" (LabelEncoder sorts alphabetically:
            # legitimate=0, phishing=1 - verified at training time).
            risk_score = float(prob[1] * 100)
            return {"risk_score": risk_score}
        except Exception as e:
            logger.error("[PhishingML] Prediction failed for %s: %s", url, e)
            return {"risk_score": 50.0, "error": str(e)}