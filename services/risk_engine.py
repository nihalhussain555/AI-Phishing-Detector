from services.connectivity_service import ConnectivityService
from services.trust_service import TrustService
from services.phishing_ml import PhishingML


def severity_for(score: float) -> str:
    """Map a 0-100 risk score onto the four threat tiers.

    Deliberately aligned with the classification thresholds below, so a
    result is never "Safe" while also being "Medium" - the two words must
    describe the same position on the scale.
    """
    if score >= 85:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"

class RiskEngine:
    """Module 4: Risk Engine that combines all factors to generate a final Risk Score."""
    
    def __init__(self):
        self.connectivity = ConnectivityService()
        self.trust = TrustService()
        self.ml_model = PhishingML()

    def _score_url(self, url):
        """ML verdict plus the model's own feature attributions.

        The attribution comes from the classifier rather than from these
        rules, so the result page can say which address properties the
        model actually used instead of implying it.
        """
        result = self.ml_model.predict(url)
        result["drivers"] = self.ml_model.feature_contributions(url)
        return result
        
    def analyze_url(self, url, deadline=None):
        """Generates the overall risk score and classification.

        *deadline* is a time.perf_counter() instant handed to every outbound
        hop so the scan can return a real verdict within the worker's time
        limit instead of being killed mid-flight.
        """

        conn_result = self.connectivity.check_connectivity(url, deadline=deadline)

        # A refused internal target is a policy decision, not a threat
        # verdict. Scoring it "Dangerous 100%" would misreport the user's
        # own router as phishing, and would tempt them to retry elsewhere.
        if conn_result.get("ssrf_blocked"):
            return {
                "url": url,
                "overall_risk_score": 0,
                "classification": "Not Scanned",
                "severity": "Unknown",
                "reasoning": [
                    conn_result.get("blocked_reason")
                    or "This destination is not publicly scannable."
                ],
                "connectivity_details": conn_result,
                "trust_details": None,
                "ml_details": None
            }

        if not conn_result.get("reachable"):
            # The model is purely lexical, so it can still score the URL even
            # though nothing answered - useful signal, but it is not a
            # verdict that the site is phishing, so the classification stays
            # honest about what actually happened.
            ml_result = self._score_url(url)
            return {
                "url": url,
                "overall_risk_score": 100,
                "classification": "Unreachable",
                "severity": "Unknown",
                "confidence": 35.0,
                "reasoning": [conn_result.get("error_message") or "Website is unreachable."]
                             + [f"URL structure alone scores {ml_result['risk_score']:.0f}% "
                                "phishing risk (lexical analysis only, no page was reached)."],
                "connectivity_details": conn_result,
                "trust_details": None,
                "ml_details": ml_result
            }
            
        trust_result = self.trust.analyze(url, deadline=deadline)

        # If the page is a 404/dead page or a parked/placeholder domain,
        # say so clearly instead of letting it fall through to a generic
        # "Safe" score - there's no real website here to judge as safe.
        if trust_result.get("details", {}).get("not_found"):
            return {
                "url": url,
                "overall_risk_score": 100,
                "classification": "Not Found",
                "severity": "Unknown",
                "confidence": 55.0,
                "reasoning": [f"The page responded with HTTP {trust_result['details'].get('http_status')} - it doesn't exist."],
                "connectivity_details": conn_result,
                "trust_details": trust_result,
                "ml_details": None
            }

        if trust_result.get("details", {}).get("is_parked"):
            return {
                "url": url,
                "overall_risk_score": 90,
                "classification": "No Real Website",
                "severity": "Unknown",
                "confidence": 60.0,
                "reasoning": ["This domain appears to be parked, for sale, or has no real content - it isn't an active website."],
                "connectivity_details": conn_result,
                "trust_details": trust_result,
                "ml_details": None
            }

        # Trust analysis can itself be refused by the guard (e.g. a redirect
        # that lands inside a private range after connectivity passed).
        if trust_result.get("details", {}).get("ssrf_blocked"):
            return {
                "url": url,
                "overall_risk_score": 0,
                "classification": "Not Scanned",
                "severity": "Unknown",
                "confidence": 0.0,
                "reasoning": [trust_result["details"].get("blocked_reason")
                              or "This destination is not publicly scannable."],
                "connectivity_details": conn_result,
                "trust_details": trust_result,
                "ml_details": None
            }

        ml_result = self._score_url(url)
        
        # Calculate final risk score (0-100)
        # Higher score = Higher risk
        
        risk_score = 0
        reasoning = []
        
        # Factor 1: ML Prediction (Weight: 40%)
        ml_risk = ml_result.get("risk_score", 0)
        risk_score += (ml_risk * 0.40)
        reasoning.append(f"ML Model Risk Score: {ml_risk}%")
        
        # Factor 2: Trust Score (Weight: 40%)
        # Trust score is 0-100 (Higher is safer). We invert it for risk.
        trust_val = trust_result.get("trust_score", 50)
        trust_risk = 100 - trust_val
        risk_score += (trust_risk * 0.40)
        reasoning.append(f"Trust Analyzer Risk Score: {trust_risk}%")
        
        # Factor 3: Connectivity/SSL (Weight: 20%)
        conn_risk = 0
        if not conn_result.get("reachable"):
            conn_risk = 100
            reasoning.append("Website is unreachable.")
        elif not conn_result.get("https_enabled"):
            conn_risk = 50
            reasoning.append("No HTTPS encryption.")
        elif not conn_result.get("ssl_valid"):
            # Only a chain the check actually rejected is evidence against the
            # site. A check that never completed proves nothing, so it charges
            # nothing - and says which of the two happened.
            if conn_result.get("ssl_check") == "rejected":
                conn_risk = 80
                reasoning.append("Invalid SSL Certificate.")
            else:
                reasoning.append("TLS certificate not assessed by this scan (no risk charged).")
        else:
            reasoning.append("Connection is secure.")
            
        risk_score += (conn_risk * 0.20)
        
        risk_score = round(risk_score, 2)
        
        # Classification
        if risk_score >= 70:
            classification = "Dangerous"
        elif risk_score >= 40:
            classification = "Suspicious"
        else:
            classification = "Safe"

        return {
            "url": url,
            "overall_risk_score": risk_score,
            "classification": classification,
            "severity": severity_for(risk_score),
            "confidence": self._confidence(ml_result, trust_result, conn_result),
            "reasoning": reasoning,
            "connectivity_details": conn_result,
            "trust_details": trust_result,
            "ml_details": ml_result
        }

    @staticmethod
    def _confidence(ml_result, trust_result, conn_result):
        """How much the signals agree, as a percentage.

        Three independent sources (lexical ML, page trust, transport
        security) pointing the same way is a confident verdict; one of them
        falling back to neutral because the page never loaded is not. This
        is reported separately from the score so the UI can never imply
        certainty the evidence does not support.
        """
        signals = []
        ml_risk = ml_result.get("risk_score", 50)
        if "error" not in ml_result:
            signals.append(abs(ml_risk - 50) / 50)
        trust_val = trust_result.get("trust_score")
        if trust_val is not None:
            signals.append(abs(trust_val - 50) / 50)
        if conn_result.get("reachable"):
            secure = bool(conn_result.get("https_enabled"))
            signals.append(0.9 if secure else 0.6)
        if not signals:
            return 40.0
        agreement = sum(signals) / len(signals)
        return round(40 + agreement * 58, 1)