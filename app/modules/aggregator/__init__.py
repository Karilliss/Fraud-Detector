from __future__ import annotations

import math
from typing import Optional, Union

from app.core.config import settings


class FraudScoreAggregator:
    """Зважений агрегатор репутаційного балу FraudScore."""

    def __init__(self, config: Optional[dict] = None):
        self.config = config or {
            "nlp_weight": settings.nlp_weight,
            "cv_weight": settings.cv_weight,
            "metadata_behavior_weight": settings.metadata_behavior_weight,
            "safe_threshold": settings.fraud_threshold_safe,
            "suspicious_threshold": settings.fraud_threshold_suspicious,
        }

    def _score(self, result: Optional[Union[dict, float]]) -> float:
        if result is None:
            return 0.0
        if isinstance(result, (int, float)):
            value = float(result)
            if not math.isfinite(value):
                raise ValueError("analyzer score must be finite")
            return min(1.0, max(0.0, value))
        if isinstance(result, dict):
            value = float(result.get("score", 0.0))
            if not math.isfinite(value):
                raise ValueError("analyzer score must be finite")
            return min(1.0, max(0.0, value))
        return 0.0

    def aggregate(self, nlp_result: Optional[Union[dict, float]] = None, cv_result: Optional[Union[dict, float]] = None, metadata_behavior_result: Optional[Union[dict, float]] = None) -> dict:
        nlp_score = self._score(nlp_result)
        cv_score = self._score(cv_result)
        metadata_score = self._score(metadata_behavior_result)

        final_score = (
            self.config["nlp_weight"] * nlp_score
            + self.config["cv_weight"] * cv_score
            + self.config["metadata_behavior_weight"] * metadata_score
        )
        weighted_score = min(1.0, round(final_score, 4))

        nlp_factors = set(nlp_result.get("risk_factors", [])) if isinstance(nlp_result, dict) else set()
        cv_factors = set(cv_result.get("risk_factors", [])) if isinstance(cv_result, dict) else set()
        behavior_factors = set(metadata_behavior_result.get("risk_factors", [])) if isinstance(metadata_behavior_result, dict) else set()
        hard_rules = []
        if "gibberish_text" in nlp_factors:
            hard_rules.append("hard_rule_gibberish_text")
        if "url_critical_signal" in nlp_factors:
            hard_rules.append("hard_rule_critical_listing_url")
        if "phishing_delivery_claim" in nlp_factors and nlp_factors.intersection({
            "suspicious_link", "url_critical_signal", "url_unverified_host", "url_shortener"
        }):
            hard_rules.append("hard_rule_phishing_delivery")
        if "prepayment_request" in nlp_factors and "off_platform_contact" in nlp_factors:
            hard_rules.append("hard_rule_off_platform_prepayment")
        if "known_fraud_photo_match" in cv_factors:
            hard_rules.append("hard_rule_known_fraud_photo")
        if "photoshop_gimp_metadata" in cv_factors and "urgency_pressure" in nlp_factors:
            hard_rules.append("hard_rule_edited_photo_with_urgency")
        if "payment_details_in_image" in cv_factors:
            hard_rules.append("hard_rule_payment_details_in_image")

        risk_factors = {
            factor
            for result in (nlp_result, cv_result, metadata_behavior_result)
            if isinstance(result, dict)
            for factor in result.get("risk_factors", [])
            if isinstance(factor, str)
        }
        risk_factors.update(hard_rules)
        image_text_mismatch = "text_image_mismatch_signal" in cv_factors
        component_threshold_verdict = None
        if nlp_score >= float(self.config.get("nlp_dangerous_threshold", 0.8)):
            component_threshold_verdict = "DANGEROUS"
        elif nlp_score >= float(self.config.get("nlp_suspicious_threshold", 0.65)):
            component_threshold_verdict = "SUSPICIOUS"
        suspicious_floor = min(
            self.config["safe_threshold"] + 0.01,
            self.config["suspicious_threshold"] - 0.0001,
        )
        score_floor = self.config["suspicious_threshold"] if hard_rules or component_threshold_verdict == "DANGEROUS" else (
            suspicious_floor if image_text_mismatch or component_threshold_verdict == "SUSPICIOUS" else 0.0
        )
        final_score = max(weighted_score, score_floor)
        if hard_rules or component_threshold_verdict == "DANGEROUS":
            verdict = "DANGEROUS"
        elif final_score <= self.config["safe_threshold"]:
            verdict = "SAFE"
        elif final_score < self.config["suspicious_threshold"]:
            verdict = "SUSPICIOUS"
        else:
            verdict = "DANGEROUS"

        return {
            "score": min(1.0, round(final_score, 4)),
            "weighted_score": weighted_score,
            "verdict": verdict,
            "risk_factors": sorted(
                {
                    *risk_factors,
                }
            ),
            "weights": {
                "nlp": self.config["nlp_weight"],
                "cv": self.config["cv_weight"],
                "metadata_behavior": self.config["metadata_behavior_weight"],
            },
            "components": {
                "nlp": nlp_score,
                "cv": cv_score,
                "metadata_behavior": metadata_score,
            },
        }


__all__ = ["FraudScoreAggregator"]
