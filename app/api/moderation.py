from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.enums import ModeratorDecision, ProcessingStatus, UserRole, Verdict
from app.core.security import get_current_user
from app.db.models import Appeal, ModerationRecord, Submission, User
from app.db.session import get_db
from app.api.submissions import _submission_score, _validate_plain_text

router = APIRouter(prefix="/moderation", tags=["moderation"])


class RequestAdditionalInfo(BaseModel):
    question: str = Field(..., min_length=1, max_length=5000)


class ModerationDecisionRequest(BaseModel):
    decision: ModeratorDecision
    reason: str = Field(..., min_length=1, max_length=5000)


def _require_moderator(user: User) -> None:
    if user.role not in {UserRole.ADMIN, UserRole.MODERATOR}:
        raise HTTPException(status_code=403, detail="moderator access required")


def _queue_item(submission: Submission, source: str, appeal: Appeal | None = None) -> dict[str, Any]:
    return {
        "submission_id": str(submission.id),
        "title": submission.title,
        "status": submission.status.value,
        "automated_verdict": submission.verdict.value if submission.verdict else None,
        "fraud_score": _submission_score(submission),
        "created_at": submission.created_at.isoformat() if submission.created_at else None,
        "source": source,
        "appeal": {
            "id": appeal.id,
            "reason": appeal.reason,
            "moderator_question": appeal.moderator_question,
            "user_response": appeal.user_response,
            "created_at": appeal.created_at.isoformat() if appeal.created_at else None,
        } if appeal else None,
        "analysis_results": submission.analysis_results,
    }


@router.get("/queue")
def moderation_queue(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    _require_moderator(current_user)
    open_appeals = (
        db.query(Appeal, Submission)
        .join(Submission, Submission.id == Appeal.submission_id)
        .filter(Appeal.resolved_at.is_(None), Submission.status == ProcessingStatus.COMPLETED)
        .order_by(Appeal.created_at.asc())
        .all()
    )
    items = [_queue_item(submission, "APPEAL", appeal) for appeal, submission in open_appeals]
    return sorted(items, key=lambda item: item["created_at"] or "")


@router.get("/count")
def moderation_count(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    _require_moderator(current_user)
    count = (
        db.query(Appeal)
        .join(Submission, Submission.id == Appeal.submission_id)
        .filter(Appeal.resolved_at.is_(None), Submission.status == ProcessingStatus.COMPLETED)
        .count()
    )
    return {"count": count}


@router.post("/appeals/{appeal_id}/request-info")
def request_appeal_information(
    appeal_id: str,
    payload: RequestAdditionalInfo,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _require_moderator(current_user)
    _validate_plain_text(payload.question, "moderator question")
    appeal = db.query(Appeal).filter(Appeal.id == appeal_id).with_for_update().first()
    if appeal is None:
        raise HTTPException(status_code=404, detail="appeal not found")
    if appeal.resolved_at is not None:
        raise HTTPException(status_code=409, detail="appeal is already resolved")
    if appeal.requested_info_at is not None and appeal.responded_at is None:
        raise HTTPException(status_code=409, detail="additional information has already been requested")
    appeal.moderator_id = str(current_user.id)
    appeal.moderator_question = payload.question
    appeal.requested_info_at = datetime.now(timezone.utc)
    appeal.user_response = None
    appeal.responded_at = None
    db.commit()
    return {"appeal_id": str(appeal.id), "requested": True, "question": appeal.moderator_question}


@router.post("/submissions/{submission_id}/decision")
def decide_submission(
    submission_id: str,
    payload: ModerationDecisionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _require_moderator(current_user)
    _validate_plain_text(payload.reason, "moderation reason")
    submission = db.query(Submission).filter(Submission.id == submission_id).with_for_update().first()
    if submission is None:
        raise HTTPException(status_code=404, detail="submission not found")
    if submission.status != ProcessingStatus.COMPLETED:
        raise HTTPException(status_code=409, detail="submission analysis is not complete")
    if db.query(ModerationRecord).filter(ModerationRecord.submission_id == submission_id).first():
        raise HTTPException(status_code=409, detail="submission has already been reviewed")

    appeal = db.query(Appeal).filter(Appeal.submission_id == submission_id, Appeal.resolved_at.is_(None)).with_for_update().first()
    if appeal is None:
        raise HTTPException(status_code=409, detail="submission is not in the moderation queue")

    human_verdict = Verdict.SAFE if payload.decision == ModeratorDecision.APPROVED else Verdict.DANGEROUS
    now = datetime.now(timezone.utc)
    if appeal is not None:
        appeal.moderator_id = str(current_user.id)
        appeal.decision = payload.decision
        appeal.final_verdict = human_verdict
        appeal.resolved_at = now
    record = ModerationRecord(
        submission_id=str(submission.id),
        moderator_id=str(current_user.id),
        decision=payload.decision,
        reason=payload.reason,
        final_verdict=human_verdict,
        fraud_score=_submission_score(submission),
    )
    db.add(record)
    db.commit()
    return {
        "submission_id": str(submission.id),
        "decision": payload.decision.value,
        "automated_verdict": submission.verdict.value if submission.verdict else None,
        "final_verdict": human_verdict.value,
        "appeal_id": str(appeal.id) if appeal else None,
    }