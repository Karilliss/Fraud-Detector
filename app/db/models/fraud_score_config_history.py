from __future__ import annotations

from typing import Any

from sqlalchemy import ForeignKey, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import BaseModel


class FraudScoreConfigHistory(BaseModel):
    __tablename__ = "fraud_score_config_history"

    changed_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    value_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)


__all__ = ["FraudScoreConfigHistory"]
