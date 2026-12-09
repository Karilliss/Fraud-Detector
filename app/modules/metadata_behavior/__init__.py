from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Optional

from PIL import ExifTags, Image

from app.core.config import settings
BEHAVIOR_FEATURES = (
    "submissions_1h",
    "submissions_24h",
    "minutes_since_last_submission",
    "account_age_days",
    "active_sessions",
    "image_count",
    "title_length",
    "description_length",
    "text_reuse_count",
    "contact_reuse_count",
    "photo_reuse_count",
)


class MetadataBehaviorAnalyzer:
    """EXIF and activity feature analysis with an optional trained IsolationForest."""

    def __init__(self, model_path: str | None = None):
        self.model = None
        self.model_threshold: float | None = None
        path = Path(model_path or settings.behavior_model_path)
        if path.is_file():
            try:
                import joblib

                artifact = joblib.load(path)
                self.model = artifact.get("model") if isinstance(artifact, dict) else artifact
                if isinstance(artifact, dict) and artifact.get("threshold") is not None:
                    self.model_threshold = float(artifact["threshold"])
            except Exception:
                self.model = None

    def _exif_features(self, media: list[Any]) -> tuple[list[dict[str, Any]], list[str], float]:
        images: list[dict[str, Any]] = []
        risk_factors: list[str] = []
        score = 0.0
        for item in media:
            path = item.get("path") if isinstance(item, dict) else item if isinstance(item, (str, Path)) else None
            if not path:
                continue
            try:
                with Image.open(path) as image:
                    exif = image.getexif()
                    parsed = {
                        ExifTags.TAGS.get(tag, str(tag)): str(value)[:256]
                        for tag, value in exif.items()
                    }
            except (OSError, ValueError):
                images.append({"exif_read_error": True})
                risk_factors.append("exif_unavailable")
                score += 0.05
                continue
            images.append(parsed)
            if not parsed:
                risk_factors.append("missing_exif")
                score += 0.08
            software = parsed.get("Software", "").lower()
            if any(name in software for name in ("photoshop", "gimp", "canva", "pixlr", "snapseed")):
                risk_factors.append("editing_software_metadata")
                score += 0.15
        return images, risk_factors, score

    def analyze(
        self,
        metadata: Optional[dict[str, Any]] = None,
        behavior: Optional[dict[str, Any]] = None,
        media: Optional[list[Any]] = None,
        rule_config: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        metadata = metadata or {}
        behavior = behavior or {}
        media = media or []
        rule_config = rule_config or {}

        score = 0.0
        risk_factors: list[str] = []

        if metadata.get("exif_missing") is True:
            score += 0.18
            risk_factors.append("missing_exif")

        if metadata.get("file_type") not in {None, "jpeg", "png", "jpg"}:
            score += 0.12
            risk_factors.append("unsupported_file_type")

        if metadata.get("source") in {"unknown", "manual", "imported"}:
            score += 0.14
            risk_factors.append("unknown_source")

        if behavior.get("is_bot") is True:
            score += 0.25
            risk_factors.append("bot_activity")

        ip_reputation = behavior.get("ip_reputation")
        if isinstance(ip_reputation, (int, float)) and ip_reputation >= 0.7:
            score += 0.22
            risk_factors.append("high_risk_ip")

        if behavior.get("suspicious_links"):
            score += min(0.2, float(behavior["suspicious_links"]) * 0.1)
            risk_factors.append("suspicious_links")

        if behavior.get("time_delta_hours") and behavior["time_delta_hours"] > 24:
            score += 0.1
            risk_factors.append("rapid_activity")

        submissions_1h = float(behavior.get("submissions_1h", 0) or 0)
        submissions_24h = float(behavior.get("submissions_24h", 0) or 0)
        minutes_since_last = float(behavior.get("minutes_since_last_submission", 10_000) or 0)
        account_age_days = float(behavior.get("account_age_days", 10_000) or 0)
        active_sessions = float(behavior.get("active_sessions", 0) or 0)
        text_reuse_count = float(behavior.get("text_reuse_count", 0) or 0)
        contact_reuse_count = float(behavior.get("contact_reuse_count", 0) or 0)
        photo_reuse_count = float(behavior.get("photo_reuse_count", 0) or 0)
        protocol_checks = {
            "submission_burst": "clear",
            "new_account_burst": "clear",
            "high_daily_activity": "clear",
            "rapid_repeat_submission": "clear",
            "multiple_active_sessions": "clear",
            "reused_listing_text": "clear",
            "reused_contact": "clear",
            "reused_photo": "clear",
        }
        burst_threshold = int(rule_config.get("behavior_burst_submissions_per_hour", settings.behavior_burst_submissions_per_hour))
        elevated_threshold = int(rule_config.get("behavior_elevated_submissions_per_hour", settings.behavior_elevated_submissions_per_hour))
        new_account_days = int(rule_config.get("behavior_new_account_days", settings.behavior_new_account_days))
        daily_threshold = int(rule_config.get("behavior_high_submissions_per_day", settings.behavior_high_submissions_per_day))
        repeat_interval = float(rule_config.get("behavior_repeat_interval_minutes", settings.behavior_repeat_interval_minutes))
        session_threshold = int(rule_config.get("behavior_active_sessions_threshold", settings.behavior_active_sessions_threshold))
        if submissions_1h >= burst_threshold:
            risk_factors.append("submission_burst")
            protocol_checks["submission_burst"] = "informational"
        elif submissions_1h >= elevated_threshold:
            risk_factors.append("elevated_submission_rate")
            protocol_checks["submission_burst"] = "informational"
        if account_age_days <= new_account_days and submissions_1h >= elevated_threshold:
            risk_factors.append("new_account_activity_burst")
            protocol_checks["new_account_burst"] = "informational"
        if submissions_24h >= daily_threshold:
            risk_factors.append("high_daily_activity")
            protocol_checks["high_daily_activity"] = "informational"
        if submissions_24h >= 3 and minutes_since_last < repeat_interval:
            risk_factors.append("rapid_repeat_submission")
            protocol_checks["rapid_repeat_submission"] = "informational"

        same_author_count = int(behavior.get("marketplace_author_submissions_24h", 0) or 0)
        same_author_threshold = int(rule_config.get(
            "behavior_same_author_listings_per_24h_threshold",
            settings.behavior_same_author_listings_per_24h_threshold,
        ))
        if same_author_count >= same_author_threshold:
            score += float(rule_config.get(
                "behavior_same_author_listings_weight",
                settings.behavior_same_author_listings_weight,
            ))
            risk_factors.append("same_marketplace_author_volume")
            protocol_checks["same_marketplace_author_volume"] = "review"
        if active_sessions >= session_threshold:
            score += 0.15
            risk_factors.append("multiple_active_sessions")
            protocol_checks["multiple_active_sessions"] = "review"
        if text_reuse_count >= settings.behavior_reused_text_threshold:
            score += 0.2
            risk_factors.append("reused_listing_text")
            protocol_checks["reused_listing_text"] = "review"
        if contact_reuse_count >= settings.behavior_reused_contact_threshold:
            score += 0.2
            risk_factors.append("reused_contact")
            protocol_checks["reused_contact"] = "review"
        if photo_reuse_count >= settings.behavior_reused_photo_threshold:
            risk_factors.append("reused_photo")
            protocol_checks["reused_photo"] = "informational"

        exif_images, exif_risks, exif_score = self._exif_features(media)
        score += exif_score
        risk_factors.extend(exif_risks)

        numeric_features = [float(behavior.get(name, 0) or 0) for name in BEHAVIOR_FEATURES]
        neutralized_features = {
            "submissions_1h": 0.0,
            "submissions_24h": 0.0,
            "minutes_since_last_submission": 10_000.0,
            "photo_reuse_count": 0.0,
        }
        model_features = [neutralized_features.get(name, value) for name, value in zip(BEHAVIOR_FEATURES, numeric_features)]
        isolation_score: float | None = None
        submitter_excluded = bool(behavior.get("submitter_behavior_excluded"))
        # Модель навчена на поведінці подавача; для URL-імпорту вона не застосовна.
        if self.model is not None and not submitter_excluded and all(math.isfinite(value) for value in numeric_features):
            try:
                decision = float(self.model.decision_function([model_features])[0])
                if math.isfinite(decision):
                    isolation_score = min(1.0, max(0.0, 0.5 - decision))
                    is_anomaly = (
                        -decision >= self.model_threshold
                        if self.model_threshold is not None
                        else self.model.predict([model_features])[0] == -1
                    )
                    if is_anomaly:
                        risk_factors.append("isolation_forest_anomaly")
                        score += max(0.2, isolation_score)
            except Exception:
                isolation_score = None

        score = min(1.0, round(score, 4))
        return {
            "score": score,
            "risk_factors": sorted(set(risk_factors)),
            "details": {
                "metadata_keys": sorted(metadata.keys()),
                "behavior_keys": sorted(behavior.keys()),
                "behavior_features": dict(zip(BEHAVIOR_FEATURES, numeric_features)),
                "marketplace_author_submissions_24h": same_author_count,
                "protocol_checks": protocol_checks,
                "isolation_forest_loaded": self.model is not None,
                "isolation_forest_skipped": "submitter_behavior_excluded" if submitter_excluded else None,
                "isolation_forest_score": isolation_score,
                "isolation_forest_threshold": self.model_threshold,
                "exif_images": exif_images,
            },
        }


__all__ = ["MetadataBehaviorAnalyzer"]
