from __future__ import annotations

from sqlalchemy import CheckConstraint, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import BaseModel


class TrainingSample(BaseModel):
    __tablename__ = "training_samples"
    __table_args__ = (
        CheckConstraint("label IN ('fraud', 'legitimate')", name="ck_training_samples_label"),
    )

    submission_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("submissions.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    label: Mapped[str] = mapped_column(String(10), nullable=False)
    labeled_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    note: Mapped[str | None] = mapped_column(Text, nullable=True)