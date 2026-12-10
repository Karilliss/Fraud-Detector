from __future__ import annotations

from sqlalchemy import ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import BaseModel


class HiddenSubmissionHistory(BaseModel):
    __tablename__ = "hidden_submission_history"
    __table_args__ = (
        UniqueConstraint("user_id", "submission_id", name="uq_hidden_history_user_submission"),
    )

    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    submission_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("submissions.id", ondelete="CASCADE"), index=True, nullable=False
    )