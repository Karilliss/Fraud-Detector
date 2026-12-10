from __future__ import annotations

import os
from datetime import datetime, timezone

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy.orm import Session

from app.core.enums import UserRole
from app.core.security import hash_password
from app.db.models import User
from app.db.session import SessionLocal


def create_first_admin(db: Session, email: str, password: str) -> User:
    try:
        normalized_email = str(TypeAdapter(EmailStr).validate_python(email)).lower()
    except ValidationError as exc:
        raise ValueError("BOOTSTRAP_ADMIN_EMAIL must be a valid email address") from exc

    if len(password) < 12 or len(password.encode("utf-8")) > 72:
        raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters and at most 72 UTF-8 bytes")
    if db.query(User).filter(User.email == normalized_email).first() is not None:
        raise ValueError("email is already registered; use the existing account instead")
    if db.query(User).filter(User.role == UserRole.ADMIN, User.is_active.is_(True)).count():
        raise ValueError("an active administrator already exists")

    admin = User(
        email=normalized_email,
        password_hash=hash_password(password),
        role=UserRole.ADMIN,
        is_active=True,
        is_verified=True,
        email_verified_at=datetime.now(timezone.utc),
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    return admin


def main() -> None:
    email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip()
    password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
    if not email or not password:
        raise SystemExit("Set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD in .env before running this one-time command")

    with SessionLocal() as db:
        try:
            admin = create_first_admin(db, email, password)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
    print(f"Created first ADMIN account: {admin.email}")


if __name__ == "__main__":
    main()