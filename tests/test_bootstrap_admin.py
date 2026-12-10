import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.enums import UserRole
from app.core.security import verify_password
from app.db.base import Base
from scripts.bootstrap_admin import create_first_admin


def test_bootstrap_admin_creates_only_a_verified_first_admin():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        with session_factory() as db:
            admin = create_first_admin(db, "first-admin@example.com", "LongAdminPass123!")
            assert admin.role == UserRole.ADMIN
            assert admin.is_active is True
            assert admin.is_verified is True
            assert verify_password("LongAdminPass123!", admin.password_hash)
            with pytest.raises(ValueError, match="active administrator already exists"):
                create_first_admin(db, "second-admin@example.com", "AnotherLongPass123!")
            with pytest.raises(ValueError, match="email is already registered"):
                create_first_admin(db, "first-admin@example.com", "AnotherLongPass123!")
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()