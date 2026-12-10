from __future__ import annotations

import math
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.fraud_score_config_history import FraudScoreConfigHistory
from app.db.models.system_setting import SystemSetting

FRAUD_SCORE_CONFIG_KEY = "fraud_score"


def default_fraud_score_config() -> dict[str, float | int]:
    return {
        "nlp_weight": settings.nlp_weight,
        "cv_weight": settings.cv_weight,
        "metadata_behavior_weight": settings.metadata_behavior_weight,
        "safe_threshold": settings.fraud_threshold_safe,
        "suspicious_threshold": settings.fraud_threshold_suspicious,
        "nlp_suspicious_threshold": settings.nlp_suspicious_threshold,
        "nlp_dangerous_threshold": settings.nlp_dangerous_threshold,
        "behavior_new_account_days": settings.behavior_new_account_days,
        "behavior_elevated_submissions_per_hour": settings.behavior_elevated_submissions_per_hour,
        "behavior_burst_submissions_per_hour": settings.behavior_burst_submissions_per_hour,
        "behavior_high_submissions_per_day": settings.behavior_high_submissions_per_day,
        "behavior_same_author_listings_per_24h_threshold": settings.behavior_same_author_listings_per_24h_threshold,
        "behavior_same_author_listings_weight": settings.behavior_same_author_listings_weight,
        "behavior_repeat_interval_minutes": settings.behavior_repeat_interval_minutes,
        "behavior_active_sessions_threshold": settings.behavior_active_sessions_threshold,
        "cv_text_image_mismatch_logit_threshold": settings.cv_text_image_mismatch_logit_threshold,
        "cv_title_image_mismatch_logit_threshold": settings.cv_title_image_mismatch_logit_threshold,
        "nlp_urgency_weight": settings.nlp_urgency_weight,
        "nlp_prepayment_weight": settings.nlp_prepayment_weight,
        "nlp_off_platform_contact_weight": settings.nlp_off_platform_contact_weight,
        "nlp_title_contact_weight": settings.nlp_title_contact_weight,
        "nlp_template_text_weight": settings.nlp_template_text_weight,
        "cv_editing_software_weight": settings.cv_editing_software_weight,
        "cv_known_fraud_photo_weight": settings.cv_known_fraud_photo_weight,
        "cv_ocr_payment_weight": settings.cv_ocr_payment_weight,
        "cv_ocr_contact_weight": settings.cv_ocr_contact_weight,
        "cv_stock_watermark_weight": settings.cv_stock_watermark_weight,
        "cv_duplicate_media_weight": settings.cv_duplicate_media_weight,
        "cv_text_image_mismatch_weight": settings.cv_text_image_mismatch_weight,
    }


def load_fraud_score_config(db: Session) -> dict[str, float | int]:
    row = db.query(SystemSetting).filter(SystemSetting.key == FRAUD_SCORE_CONFIG_KEY).first()
    if row is None or not isinstance(row.value_json, dict):
        return default_fraud_score_config()
    defaults = default_fraud_score_config()
    try:
        values = {
            key: int(row.value_json.get(key, default)) if isinstance(default, int)
            else float(row.value_json.get(key, default))
            for key, default in defaults.items()
        }
    except (TypeError, ValueError, OverflowError):
        return defaults
    if not all(math.isfinite(float(value)) for value in values.values()):
        return defaults
    bounded_keys = {
        key for key in values
        if key.endswith("_weight") or key in {
            "safe_threshold", "suspicious_threshold", "nlp_suspicious_threshold", "nlp_dangerous_threshold"
        }
    }
    if any(not 0 <= values[key] <= 1 for key in bounded_keys):
        return defaults
    if abs(sum(values[key] for key in ("nlp_weight", "cv_weight", "metadata_behavior_weight")) - 1.0) > 1e-6:
        return defaults
    if values["safe_threshold"] >= values["suspicious_threshold"]:
        return defaults
    if values["nlp_suspicious_threshold"] >= values["nlp_dangerous_threshold"]:
        return defaults
    logit_keys = ("cv_text_image_mismatch_logit_threshold", "cv_title_image_mismatch_logit_threshold")
    if any(not -100 <= values[key] <= 0 for key in logit_keys):
        return defaults
    if any(values[key] < 0 for key in values if key not in logit_keys and key not in bounded_keys):
        return defaults
    if values["behavior_burst_submissions_per_hour"] < values["behavior_elevated_submissions_per_hour"]:
        return defaults
    return values


def save_fraud_score_config(
    db: Session,
    values: dict[str, Any],
    changed_by_user_id: str | None = None,
) -> SystemSetting:
    row = db.query(SystemSetting).filter(SystemSetting.key == FRAUD_SCORE_CONFIG_KEY).with_for_update().first()
    if row is None:
        row = SystemSetting(key=FRAUD_SCORE_CONFIG_KEY, value_json=dict(values))
        db.add(row)
    else:
        row.value_json = dict(values)
    db.add(FraudScoreConfigHistory(changed_by_user_id=changed_by_user_id, value_json=dict(values)))
    db.commit()
    db.refresh(row)
    return row