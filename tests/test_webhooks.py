import hashlib
import hmac
import json
from datetime import datetime, timezone

import pytest

from app.core.config import settings
from app.core.config import Settings
from app.webhooks import WebhookDeliveryError, build_completion_webhook, deliver_completion_webhook


def test_completion_webhook_is_json_and_hmac_signed(monkeypatch):
    monkeypatch.setattr(settings, "completed_webhook_url", "https://hooks.example.test/fraud")
    monkeypatch.setattr(settings, "completed_webhook_secret", "test-secret")
    completed_at = datetime.now(timezone.utc)
    body, headers = build_completion_webhook(
        "submission-1", "COMPLETED", 0.75, "DANGEROUS", {"degraded": False}, completed_at, "delivery-1"
    )

    payload = json.loads(body)
    timestamp = headers["X-FraudDetector-Timestamp"]
    expected = hmac.new(
        b"test-secret", timestamp.encode("ascii") + b"." + body, hashlib.sha256
    ).hexdigest()
    assert payload["event"] == "submission.completed"
    assert payload["event_id"] == "delivery-1"
    assert payload["data"]["fraud_score"] == 0.75
    assert headers["X-FraudDetector-Signature"] == f"sha256={expected}"


def test_completion_webhook_requires_https_and_no_credentials(monkeypatch):
    monkeypatch.setattr(settings, "completed_webhook_secret", "test-secret")
    for url in ("http://hooks.example.test/path", "https://user:pass@hooks.example.test/path"):
        monkeypatch.setattr(settings, "completed_webhook_url", url)
        with pytest.raises(WebhookDeliveryError):
            build_completion_webhook("submission-1", "COMPLETED", 0.1, "SAFE", {}, None, "delivery-1")


def test_webhook_settings_require_complete_https_configuration():
    with pytest.raises(ValueError):
        Settings(completed_webhook_url="https://hooks.example.test/fraud")
    with pytest.raises(ValueError):
        Settings(completed_webhook_url="http://hooks.example.test/fraud", completed_webhook_secret="secret")
    configured = Settings(
        completed_webhook_url="https://hooks.example.test/fraud",
        completed_webhook_secret="secret",
    )
    assert configured.completed_webhook_url.startswith("https://")


def test_completion_webhook_delivery_does_not_follow_redirects(monkeypatch):
    monkeypatch.setattr(settings, "completed_webhook_url", "https://hooks.example.test/fraud")
    monkeypatch.setattr(settings, "completed_webhook_secret", "test-secret")
    monkeypatch.setattr(settings, "completed_webhook_timeout_seconds", 3.0)
    calls = {}

    class Response:
        status_code = 204

        def raise_for_status(self):
            return None

    def fake_post(url, **kwargs):
        calls["url"] = url
        calls.update(kwargs)
        return Response()

    monkeypatch.setattr("app.webhooks.httpx.post", fake_post)
    result = deliver_completion_webhook(
        "submission-1", "COMPLETED", 0.2, "SAFE", {}, datetime.now(timezone.utc), "delivery-1"
    )
    assert result == {"status": "delivered", "http_status": 204}
    assert calls["follow_redirects"] is False
    assert calls["timeout"] == 3.0
    assert calls["headers"]["X-FraudDetector-Delivery"] == "delivery-1"
