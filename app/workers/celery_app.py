import logging
import math
import os
import socket
from datetime import datetime, timedelta, timezone
from typing import Any

from celery import Celery, chord
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.enums import ProcessingStatus, Verdict

logger = logging.getLogger(__name__)


def _is_host_available(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


is_local_runtime = not _is_host_available("redis", 6379) or not _is_host_available("rabbitmq", 5672)
broker_url = "memory://" if is_local_runtime else settings.celery_broker_url
backend_url = "cache+memory://" if is_local_runtime else settings.redis_url
if not is_local_runtime:
    backend_url = settings.celery_result_backend_url

# Celery 5.7 prioritizes CELERY_RESULT_BACKEND from the environment over constructor defaults.
os.environ["CELERY_RESULT_BACKEND"] = backend_url
celery_app = Celery("fraud", broker=broker_url, backend=backend_url)
celery_app.conf.update(
    imports=("app.modules.registry",),
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    broker_connection_retry_on_startup=True,
    result_expires=3600,
)
if is_local_runtime:
    celery_app.conf.task_always_eager = True


def _fallback_result(module_name: str, failure: str) -> dict[str, Any]:
    return {
        "module": module_name,
        "score": settings.analysis_failure_default_score,
        "risk_factors": ["analysis_module_unavailable"],
        "details": {"degraded": True, "failure": failure},
        "degraded": True,
    }


def _module_timeout(module_name: str) -> int:
    return {
        "nlp": settings.analysis_nlp_timeout_seconds,
        "cv": settings.analysis_cv_timeout_seconds,
        "metadata_behavior": settings.analysis_metadata_behavior_timeout_seconds,
    }[module_name]


def _analysis_context(db: Session, submission_id: str) -> dict[str, Any] | None:
    from app.core.runtime_config import load_fraud_score_config
    from app.db.models import AuthSession, FraudPhotoHash, Submission, SubmissionMedia, User

    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if submission is None:
        return None

    media_rows = db.query(SubmissionMedia).filter(SubmissionMedia.submission_id == submission_id).all()
    media = []
    photo_reuse_count = 0
    for item in media_rows:
        prior_exact_match_query = db.query(SubmissionMedia.id).join(
            Submission, Submission.id == SubmissionMedia.submission_id
        ).filter(
            SubmissionMedia.sha256 == item.sha256,
            SubmissionMedia.submission_id != submission.id,
        )
        if submission.user_id:
            prior_exact_match_query = prior_exact_match_query.filter(Submission.user_id.is_distinct_from(submission.user_id))
        prior_exact_match = prior_exact_match_query.first()
        photo_reuse_count += int(prior_exact_match is not None)
        media.append({
            "id": str(item.id),
            "path": os.path.join(settings.media_storage_path, item.storage_key),
            "file_type": item.content_type.partition("/")[2],
            "size_bytes": item.size_bytes,
            "width": item.width,
            "height": item.height,
            "duplicate": prior_exact_match is not None,
            "duplicate_kind": "prior_submission_exact_sha256" if prior_exact_match else None,
        })
    metadata: dict[str, Any] = {}
    now = datetime.now(timezone.utc)
    recent_cutoff = now - timedelta(hours=settings.behavior_lookback_hours)
    one_hour_cutoff = now - timedelta(hours=1)
    prior_submissions = []
    if submission.user_id:
        prior_submissions = db.query(Submission.created_at).filter(
            Submission.user_id == submission.user_id,
            Submission.id != submission.id,
            Submission.created_at >= recent_cutoff,
        ).order_by(Submission.created_at.desc()).limit(100).all()
    user = db.query(User).filter(User.id == submission.user_id).first() if submission.user_id else None
    session_count = 0
    if submission.user_id:
        session_count = db.query(func.count(AuthSession.id)).filter(
            AuthSession.user_id == submission.user_id,
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at >= now,
        ).scalar() or 0
    if prior_submissions:
        latest_created_at = prior_submissions[0][0]
        if latest_created_at.tzinfo is None:
            latest_created_at = latest_created_at.replace(tzinfo=timezone.utc)
        minutes_since_last = max(0.0, (now - latest_created_at).total_seconds() / 60.0)
    else:
        minutes_since_last = 10_000.0
    text_reuse_query = db.query(func.count(Submission.id)).filter(
        Submission.id != submission.id,
        func.lower(func.trim(Submission.title)) == submission.title.strip().lower(),
        func.lower(func.trim(Submission.description)) == submission.description.strip().lower(),
    )
    imported_listing = bool(
        isinstance(submission.metadata_json, dict) and submission.metadata_json.get("listing_url")
    )
    if imported_listing and submission.user_id:
        # URL-імпорт: повторні перевірки того самого оголошення тим самим користувачем — не сигнал.
        text_reuse_query = text_reuse_query.filter(Submission.user_id.is_distinct_from(submission.user_id))
    text_reuse_count = text_reuse_query.scalar() or 0
    contact_reuse_count = 0
    if submission.contact_email:
        contact_reuse_query = db.query(func.count(Submission.id)).filter(
            Submission.id != submission.id,
            func.lower(func.trim(Submission.contact_email)) == submission.contact_email.strip().lower(),
        )
        if submission.user_id:
            contact_reuse_query = contact_reuse_query.filter(Submission.user_id.is_distinct_from(submission.user_id))
        contact_reuse_count = contact_reuse_query.scalar() or 0
    marketplace_author_submissions_24h = 0
    if submission.marketplace_author_hash:
        marketplace_author_submissions_24h = db.query(func.count(Submission.id)).filter(
            Submission.marketplace_author_hash == submission.marketplace_author_hash,
            Submission.created_at >= now - timedelta(hours=24),
        ).scalar() or 0
    behavior = {
        "submissions_1h": sum(
            1 for (created_at,) in prior_submissions
            if (created_at.replace(tzinfo=timezone.utc) if created_at.tzinfo is None else created_at) >= one_hour_cutoff
        ) + 1,
        "submissions_24h": len(prior_submissions) + 1,
        "minutes_since_last_submission": minutes_since_last,
        "account_age_days": max(0, (now - (user.created_at.replace(tzinfo=timezone.utc) if user and user.created_at and user.created_at.tzinfo is None else user.created_at if user and user.created_at else now)).days),
        "active_sessions": int(session_count),
        "has_contact": int(bool(submission.contact_email)),
        "image_count": len(media_rows),
        "title_length": len(submission.title),
        "description_length": len(submission.description),
        "text_reuse_count": int(text_reuse_count),
        "contact_reuse_count": int(contact_reuse_count),
        "photo_reuse_count": photo_reuse_count,
        "marketplace_author_submissions_24h": int(marketplace_author_submissions_24h),
    }
    if imported_listing:
        # Поведінку акаунта перевіряючого не враховуємо: оголошення подано по URL,
        # релевантні лише ознаки автора з маркетплейсу (marketplace_author_hash).
        behavior.update({
            "submissions_1h": 1,
            "submissions_24h": 1,
            "minutes_since_last_submission": 10_000.0,
            "account_age_days": 10_000,
            "active_sessions": 0,
            "submitter_behavior_excluded": True,
        })
    known_photo_hashes = [
        value[0]
        for value in db.query(FraudPhotoHash.phash).filter(FraudPhotoHash.active.is_(True)).limit(10_000).all()
    ]
    return {
        "title": submission.title,
        "description": submission.description,
        "text": "\n".join((submission.title, submission.description)),
        "description": submission.description,
        "media": media,
        "metadata": metadata,
        "behavior": behavior,
        "known_photo_hashes": known_photo_hashes,
        "rule_config": load_fraud_score_config(db),
        "listing_url_analysis": (
            submission.metadata_json.get("listing_url_analysis", {})
            if isinstance(submission.metadata_json, dict) else {}
        ),
    }


def _normalized_result(module_name: str, result: dict[str, Any]) -> dict[str, Any]:
    score = float(result.get("score", settings.analysis_failure_default_score))
    if not math.isfinite(score):
        raise ValueError("analyzer returned a non-finite score")
    raw_risk_spans = result.get("risk_spans", [])
    risk_spans = [
        {
            "start": span["start"],
            "end": span["end"],
            "text": span["text"],
            "factor": str(span.get("factor", "risk_signal")),
            **({"field": span["field"]} if isinstance(span.get("field"), str) else {}),
        }
        for span in raw_risk_spans
        if isinstance(span, dict)
        and isinstance(span.get("start"), int)
        and isinstance(span.get("end"), int)
        and isinstance(span.get("text"), str)
    ] if isinstance(raw_risk_spans, list) else []
    return {
        "module": module_name,
        "score": min(1.0, max(0.0, score)),
        "risk_factors": sorted({str(item) for item in result.get("risk_factors", [])}),
        "risk_spans": risk_spans,
        "details": result.get("details", {}) if isinstance(result.get("details", {}), dict) else {},
        "degraded": False,
    }


@celery_app.task(name="ping")
def ping():
    return "pong"


@celery_app.task(
    bind=True,
    name="analyze_module",
    max_retries=settings.analysis_max_retries,
    default_retry_delay=settings.analysis_retry_delay_seconds,
    acks_late=True,
)
def analyze_module(self, submission_id: str, module_name: str) -> dict[str, Any]:
    from app.db.session import SessionLocal
    from app.modules.registry import analyzer_registry

    try:
        with SessionLocal() as db:
            context = _analysis_context(db, submission_id)
        if context is None:
            return _fallback_result(module_name, "submission_missing")
        plugin = analyzer_registry.get(module_name)
        return _normalized_result(module_name, plugin.analyze(context))
    except SoftTimeLimitExceeded as exc:
        if self.request.retries < settings.analysis_max_retries:
            raise self.retry(exc=exc, countdown=settings.analysis_retry_delay_seconds)
        logger.warning("Analyzer %s timed out for submission %s", module_name, submission_id)
        return _fallback_result(module_name, "timeout")
    except Exception as exc:
        if self.request.retries < settings.analysis_max_retries:
            raise self.retry(exc=exc, countdown=settings.analysis_retry_delay_seconds)
        logger.exception("Analyzer %s failed for submission %s", module_name, submission_id)
        return _fallback_result(module_name, "module_error")


@celery_app.task(name="finalize_analysis")
def finalize_analysis(module_results: list[dict[str, Any]], submission_id: str) -> dict[str, Any]:
    from app.db.models import Submission
    from app.db.session import SessionLocal
    from app.core.runtime_config import load_fraud_score_config
    from app.modules.aggregator import FraudScoreAggregator
    from app.modules.registry import analyzer_registry

    by_name = {
        result.get("module"): result
        for result in module_results or []
        if isinstance(result, dict) and isinstance(result.get("module"), str)
    }
    normalized = {
        name: by_name.get(name) or _fallback_result(name, "module_result_missing")
        for name in analyzer_registry.names()
    }
    with SessionLocal() as db:
        fraud_score_config = load_fraud_score_config(db)
    aggregate = FraudScoreAggregator(config=fraud_score_config).aggregate(
        nlp_result=normalized.get("nlp"),
        cv_result=normalized.get("cv"),
        metadata_behavior_result=normalized.get("metadata_behavior"),
    )
    degraded = any(result.get("degraded", False) for result in normalized.values())
    analysis_results = {"modules": normalized, "aggregator": aggregate, "degraded": degraded}
    verdict = Verdict(aggregate["verdict"])
    summary = f"Автоматичний аналіз завершено. FraudScore: {aggregate['score']:.4f}; verdict: {verdict.value}."
    if degraded:
        summary += " Частина модулів працювала з fallback-оцінкою."

    completed_at = None
    with SessionLocal() as db:
        submission = db.query(Submission).filter(Submission.id == submission_id).with_for_update().first()
        if submission is None:
            return {"submission_id": submission_id, "status": "missing"}
        if submission.status == ProcessingStatus.COMPLETED:
            return {"submission_id": submission_id, "status": submission.status.value}
        submission.analysis_results = analysis_results
        if not isinstance(submission.metadata_json, dict):
            submission.metadata_json = {}
        submission.metadata_json["fraud_score"] = aggregate["score"]
        submission.fraud_score = aggregate["score"]
        submission.verdict = verdict
        submission.result_summary = summary
        submission.status = ProcessingStatus.COMPLETED
        db.commit()
        completed_at = submission.updated_at
        outcome = {
            "submission_id": submission_id,
            "status": submission.status.value,
            "fraud_score": submission.fraud_score,
            "verdict": submission.verdict.value,
            "degraded": degraded,
        }

    try:
        deliver_completion_webhook.delay(submission_id)
    except Exception:
        logger.exception("Unable to enqueue completion webhook for submission %s", submission_id)
    return outcome


@celery_app.task(
    bind=True,
    name="deliver_completion_webhook",
    max_retries=settings.completed_webhook_max_retries,
    default_retry_delay=settings.completed_webhook_retry_delay_seconds,
)
def deliver_completion_webhook(self, submission_id: str) -> dict[str, Any]:
    from app.db.models import Submission
    from app.db.session import SessionLocal
    from app.webhooks import WebhookDeliveryError, deliver_completion_webhook as send_webhook

    with SessionLocal() as db:
        submission = db.query(Submission).filter(Submission.id == submission_id).first()
        if submission is None or submission.status != ProcessingStatus.COMPLETED:
            return {"submission_id": submission_id, "status": "not_completed"}
        values = (
            str(submission.id),
            submission.status.value,
            submission.fraud_score,
            submission.verdict.value if submission.verdict else None,
            submission.analysis_results,
            submission.updated_at,
        )
    if not settings.completed_webhook_url or not settings.completed_webhook_secret:
        return {"submission_id": submission_id, "status": "disabled"}
    try:
        result = send_webhook(*values, delivery_id=self.request.id or submission_id)
        return {"submission_id": submission_id, **result}
    except WebhookDeliveryError as exc:
        if self.request.retries >= settings.completed_webhook_max_retries:
            logger.error("Completion webhook retries exhausted for submission %s", submission_id)
            return {"submission_id": submission_id, "status": "failed"}
        delay = settings.completed_webhook_retry_delay_seconds * (2 ** self.request.retries)
        raise self.retry(exc=exc, countdown=delay)
        return {
            "submission_id": submission_id,
            "status": submission.status.value,
            "fraud_score": submission.fraud_score,
            "verdict": submission.verdict.value,
            "degraded": degraded,
        }


@celery_app.task(name="finalize_failed_analysis")
def finalize_failed_analysis(request: Any, exc: Any, traceback: Any, submission_id: str) -> dict[str, Any]:
    # Страховка: якщо chord впав (напр., hard time limit модуля), все одно завершуємо аналіз.
    logger.error("Analysis chord failed for submission %s: %r", submission_id, exc)
    return finalize_analysis(None, submission_id)


@celery_app.task(name="analyze_submission")
def analyze_submission(submission_id: str) -> dict[str, Any]:
    from app.db.models import Submission
    from app.db.session import SessionLocal
    from app.modules.registry import analyzer_registry

    with SessionLocal() as db:
        submission = db.query(Submission).filter(Submission.id == submission_id).with_for_update().first()
        if submission is None:
            return {"submission_id": submission_id, "status": "missing"}
        if submission.status == ProcessingStatus.COMPLETED:
            return {"submission_id": submission_id, "status": submission.status.value}
        submission.status = ProcessingStatus.ANALYZING
        db.commit()

    header = []
    for module_name in analyzer_registry.names():
        timeout = _module_timeout(module_name)
        header.append(
            analyze_module.s(submission_id, module_name).set(
                soft_time_limit=timeout,
                time_limit=timeout + settings.analysis_timeout_grace_seconds,
                max_retries=settings.analysis_max_retries,
                default_retry_delay=settings.analysis_retry_delay_seconds,
            )
        )

    try:
        workflow = chord(
            header,
            finalize_analysis.s(submission_id).on_error(finalize_failed_analysis.s(submission_id)),
        )
        result = workflow.apply_async()
        return {"submission_id": submission_id, "status": ProcessingStatus.ANALYZING.value, "task_id": result.id}
    except Exception:
        logger.exception("Unable to dispatch analysis chord for submission %s", submission_id)
        fallback_results = [
            _fallback_result(module_name, "analysis_dispatch_error")
            for module_name in analyzer_registry.names()
        ]
        return finalize_analysis(fallback_results, submission_id)
