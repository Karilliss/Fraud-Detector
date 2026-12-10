from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.enums import ModeratorDecision, Verdict
from app.db.base import BaseModel


class Appeal(BaseModel):
    __tablename__ = "appeals"
    __table_args__ = (UniqueConstraint("submission_id", name="uq_appeals_submission_id"),)

    submission_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("submissions.id", ondelete="CASCADE"), index=True, nullable=False
    )
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    moderator_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    moderator_question: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    requested_info_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    user_response: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    responded_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    decision: Mapped[Optional[ModeratorDecision]] = mapped_column(
        SAEnum(ModeratorDecision, native_enum=False, validate_strings=True), nullable=True
    )
    final_verdict: Mapped[Optional[Verdict]] = mapped_column(
        SAEnum(Verdict, native_enum=False, validate_strings=True), nullable=True
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)