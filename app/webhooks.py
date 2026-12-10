from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from app.core.config import settings


class WebhookDeliveryError(RuntimeError):
    pass


def build_completion_webhook(
    submission_id: str,
    status: str,
    fraud_score: float | None,
    verdict: str | None,
    analysis_results: dict | None,
    completed_at: datetime | None,
    delivery_id: str,
) -> tuple[bytes, dict[str, str]] | None:
    endpoint = settings.completed_webhook_url
    secret = settings.completed_webhook_secret
    if not endpoint or not secret:
        return None

    parsed = urlsplit(endpoint)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise WebhookDeliveryError("completion webhook must be a credential-free HTTPS URL")

    timestamp = str(int(datetime.now(timezone.utc).timestamp()))
    payload = {
        "event": "submission.completed",
        "event_id": delivery_id,
        "occurred_at": completed_at.isoformat() if completed_at else datetime.now(timezone.utc).isoformat(),
        "data": {
            "submission_id": submission_id,
            "status": status,
            "fraud_score": fraud_score,
            "verdict": verdict,
            "analysis_results": analysis_results,
        },
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signed_content = timestamp.encode("ascii") + b"." + body
    signature = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "X-FraudDetector-Event": "submission.completed",
        "X-FraudDetector-Delivery": delivery_id,
        "X-FraudDetector-Timestamp": timestamp,
        "X-FraudDetector-Signature": f"sha256={signature}",
    }
    return body, headers


def deliver_completion_webhook(
    submission_id: str,
    status: str,
    fraud_score: float | None,
    verdict: str | None,
    analysis_results: dict | None,
    completed_at: datetime | None,
    delivery_id: str,
) -> dict[str, str | int]:
    message = build_completion_webhook(
        submission_id, status, fraud_score, verdict, analysis_results, completed_at, delivery_id
    )
    if message is None:
        return {"status": "disabled"}

    body, headers = message
    try:
        response = httpx.post(
            settings.completed_webhook_url,
            content=body,
            headers=headers,
            timeout=settings.completed_webhook_timeout_seconds,
            follow_redirects=False,
            trust_env=False,
        )
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise WebhookDeliveryError("completion webhook delivery failed") from exc
    return {"status": "delivered", "http_status": response.status_code}