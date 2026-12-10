from __future__ import annotations

from sqlalchemy import Boolean, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import BaseModel


class FraudPhotoHash(BaseModel):
    __tablename__ = "fraud_photo_hashes"

    phash: Mapped[str] = mapped_column(String(16), unique=True, index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(255), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)