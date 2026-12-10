from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from sqlalchemy import Enum as SAEnum, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import ModeratorDecision, Verdict
from app.db.base import BaseModel

if TYPE_CHECKING:
    from app.db.models.submission import Submission
    from app.db.models.user import User


class ModerationRecord(BaseModel):
    __tablename__ = "moderation_history"

    submission_id: Mapped[str] = mapped_column(String(36), ForeignKey("submissions.id"), nullable=False, index=True)
    moderator_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    decision: Mapped[ModeratorDecision] = mapped_column(
        SAEnum(ModeratorDecision, native_enum=False, validate_strings=True),
        nullable=False,
    )
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    final_verdict: Mapped[Optional[Verdict]] = mapped_column(
        SAEnum(Verdict, native_enum=False, validate_strings=True),
        nullable=True,
    )
    fraud_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True, default=0.0)

    submission: Mapped["Submission"] = relationship(back_populates="moderation_history")
    moderator: Mapped["User"] = relationship(back_populates="moderation_history")


__all__ = ["ModerationRecord"]
