from __future__ import annotations

from typing import TYPE_CHECKING, Any, Optional

from sqlalchemy import JSON, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import ProcessingStatus, Verdict
from app.db.base import BaseModel

if TYPE_CHECKING:
    from app.db.models.moderation import ModerationRecord
    from app.db.models.submission_media import SubmissionMedia


class Submission(BaseModel):
    __tablename__ = "submissions"

    user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    marketplace_author_hash: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    contact_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    metadata_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    status: Mapped[ProcessingStatus] = mapped_column(
        default=ProcessingStatus.PENDING,
        nullable=False,
    )
    verdict: Mapped[Optional[Verdict]] = mapped_column(
        default=None,
        nullable=True,
    )
    fraud_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    analysis_results: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    result_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    moderation_history: Mapped[list["ModerationRecord"]] = relationship(
        back_populates="submission",
        cascade="all, delete-orphan",
    )
    media: Mapped[list["SubmissionMedia"]] = relationship(
        back_populates="submission",
        cascade="all, delete-orphan",
    )
