import math
from urllib.parse import urlsplit

from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "sqlite:///./fraud_detector.db"
    celery_broker_url: str = "memory://"
    celery_result_backend_url: str = "redis://redis:6379/1"
    redis_url: str = "redis://redis:6379/0"
    jwt_secret: str = "dev-secret-key"
    log_level: str = "INFO"
    access_token_ttl_minutes: int = 60
    refresh_token_ttl_minutes: int = 1440
    email_verification_ttl_hours: int = 24
    password_reset_ttl_minutes: int = 30
    auth_cookie_secure: bool = False
    cors_allowed_origins: list[str] = Field(default_factory=list)
    rate_limit_backend: Literal["memory", "redis"] = "memory"
    max_login_attempts: int = 5
    login_lockout_minutes: int = 15
    login_rate_limit_requests: int = 10
    rate_limit_ip_requests: int = 120
    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60
    mailhog_smtp_host: str = "mailhog"
    mailhog_smtp_port: int = 1025
    smtp_host: str = "mailhog"
    smtp_port: int = 1025
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_use_starttls: bool = False
    smtp_use_ssl: bool = False
    smtp_from_email: str = "fraud-detector@localhost"
    app_base_url: str = "http://localhost:8000"
    max_image_size_bytes: int = 8 * 1024 * 1024
    max_image_pixels: int = 25_000_000
    max_images_per_submission: int = 3
    max_submission_body_bytes: int = 34 * 1024 * 1024
    daily_submission_quota: int = 100
    quota_timezone_offset_hours: int = 2
    media_storage_path: str = "/data/media"
    analysis_failure_default_score: float = 0.5
    analysis_nlp_timeout_seconds: int = 2
    analysis_cv_timeout_seconds: int = 12
    analysis_metadata_behavior_timeout_seconds: int = 6
    analysis_timeout_grace_seconds: int = 2
    cv_time_budget_seconds: float = 8.0
    analysis_max_retries: int = 1
    analysis_retry_delay_seconds: float = 0.5
    nlp_model_path: str = "/data/models/nlp_model.joblib"
    behavior_model_path: str = "/data/models/behavior_model.joblib"
    ai_image_detector_model_path: str = "/data/models/ai_image_detector.onnx"
    ai_image_detector_model_id: str = "Organika/sdxl-detector"
    ai_image_detector_revision: str = "6f3a829d0fdc4043bdab8a6f0b0a20ecccfd9e23"
    siglip2_model_path: str = "/data/models/siglip2/onnx/model_int8.onnx"
    siglip2_tokenizer_path: str = "/data/models/siglip2/tokenizer.json"
    siglip2_model_id: str = "onnx-community/siglip2-base-patch16-224-ONNX"
    siglip2_model_revision: str = "dedd1e35000301332db9d8d769b3c0f9d5af72ad"
    siglip2_max_tokens: int = 64
    cv_onnx_intra_op_threads: int = Field(default=2, ge=1, le=64)
    cv_text_image_mismatch_logit_threshold: float = -13.0
    cv_title_image_mismatch_logit_threshold: float = -12.5
    cv_ai_region_score_drop_threshold: float = 0.02
    fraud_photo_hash_distance: int = 8
    ocr_language: str = "ukr+eng"
    behavior_lookback_hours: int = 24
    behavior_new_account_days: int = 7
    behavior_elevated_submissions_per_hour: int = 5
    behavior_burst_submissions_per_hour: int = 10
    behavior_high_submissions_per_day: int = 25
    behavior_same_author_listings_per_24h_threshold: int = 5
    behavior_same_author_listings_weight: float = 0.15
    behavior_repeat_interval_minutes: float = 2.0
    behavior_reused_text_threshold: int = 2
    behavior_reused_contact_threshold: int = 3
    behavior_reused_photo_threshold: int = 1
    cv_ai_generated_probability_threshold: float = 0.9
    cv_ai_generated_score_weight: float = 0.0
    cv_text_image_similarity_threshold: float = 0.2
    cv_reverse_image_similarity_threshold: float = 0.9
    dataset_splits_path: str = "artifacts/dataset_splits"
    completed_webhook_url: str | None = None
    completed_webhook_secret: str | None = None
    completed_webhook_timeout_seconds: float = 5.0
    completed_webhook_max_retries: int = 3
    completed_webhook_retry_delay_seconds: float = 1.0

    nlp_weight: float = 0.40
    cv_weight: float = 0.35
    metadata_behavior_weight: float = 0.25
    fraud_threshold_safe: float = 0.35
    fraud_threshold_suspicious: float = 0.66
    nlp_suspicious_threshold: float = 0.65
    nlp_dangerous_threshold: float = 0.80
    nlp_insufficient_text_score: float = 0.75
    behavior_active_sessions_threshold: int = 6
    nlp_urgency_weight: float = 0.25
    nlp_prepayment_weight: float = 0.40
    nlp_off_platform_contact_weight: float = 0.30
    nlp_title_contact_weight: float = 0.20
    nlp_template_text_weight: float = 0.15
    cv_editing_software_weight: float = 0.25
    cv_known_fraud_photo_weight: float = 0.50
    cv_ocr_payment_weight: float = 0.45
    cv_ocr_contact_weight: float = 0.35
    cv_stock_watermark_weight: float = 0.15
    cv_duplicate_media_weight: float = 0.30
    cv_text_image_mismatch_weight: float = 0.25

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

    @model_validator(mode="after")
    def validate_completion_webhook(self):
        has_url = bool(self.completed_webhook_url)
        has_secret = bool(self.completed_webhook_secret)
        if has_url != has_secret:
            raise ValueError("COMPLETED_WEBHOOK_URL and COMPLETED_WEBHOOK_SECRET must be configured together")
        if has_url:
            parsed = urlsplit(self.completed_webhook_url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("COMPLETED_WEBHOOK_URL must be a credential-free HTTPS URL")
        if self.completed_webhook_timeout_seconds <= 0 or self.completed_webhook_max_retries < 0:
            raise ValueError("webhook timeout must be positive and retry count cannot be negative")
        if not 1 <= self.smtp_port <= 65535:
            raise ValueError("SMTP_PORT must be between 1 and 65535")
        if bool(self.smtp_username) != bool(self.smtp_password):
            raise ValueError("SMTP_USERNAME and SMTP_PASSWORD must be configured together")
        if self.smtp_use_starttls and self.smtp_use_ssl:
            raise ValueError("SMTP_USE_STARTTLS and SMTP_USE_SSL cannot both be enabled")
        if self.siglip2_max_tokens < 1:
            raise ValueError("SIGLIP2_MAX_TOKENS must be positive")
        if not math.isfinite(self.cv_text_image_mismatch_logit_threshold) or self.cv_text_image_mismatch_logit_threshold > 0:
            raise ValueError("CV_TEXT_IMAGE_MISMATCH_LOGIT_THRESHOLD must be a finite non-positive logit")
        if not math.isfinite(self.cv_title_image_mismatch_logit_threshold) or self.cv_title_image_mismatch_logit_threshold > 0:
            raise ValueError("CV_TITLE_IMAGE_MISMATCH_LOGIT_THRESHOLD must be a finite non-positive logit")
        if not 0 <= self.cv_ai_region_score_drop_threshold <= 1:
            raise ValueError("CV_AI_REGION_SCORE_DROP_THRESHOLD must be between 0 and 1")
        for name in (
            "cv_ai_generated_probability_threshold",
            "cv_ai_generated_score_weight",
            "cv_text_image_similarity_threshold",
            "cv_reverse_image_similarity_threshold",
        ):
            value = getattr(self, name)
            if not 0 <= value <= 1:
                raise ValueError(f"{name} must be between 0 and 1")
        return self


settings = Settings()
