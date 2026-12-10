from __future__ import annotations

import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Union

import bcrypt
from fastapi import Depends, HTTPException, Request, status
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.enums import UserRole
from app.db.models import AuthSession, User
from app.db.session import get_db

ALGORITHM = "HS256"
ACCESS_TOKEN_TTL_MINUTES = settings.access_token_ttl_minutes
REFRESH_TOKEN_TTL_MINUTES = settings.refresh_token_ttl_minutes


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed_password.encode("utf-8"))
    except ValueError:
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_token(
    subject: str,
    role: Union[UserRole, str],
    token_type: str,
    expires_minutes: int,
    session_id: Optional[str] = None,
) -> str:
    expiry = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    payload: dict[str, Any] = {
        "sub": str(subject),
        "role": str(role).upper(),
        "token_type": token_type,
        "jti": secrets.token_urlsafe(16),
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": int(expiry.timestamp()),
    }
    if session_id is not None:
        payload["sid"] = session_id
    return jwt.encode(payload, settings.jwt_secret, algorithm=ALGORITHM)


def decode_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[ALGORITHM])
    except JWTError as exc:
        raise ValueError("invalid token") from exc


def get_user_by_token(db: Session, token: str) -> Optional[User]:
    try:
        payload = decode_token(token)
    except ValueError:
        return None
    if payload.get("token_type") != "access":
        return None
    user_id = payload.get("sub")
    session_id = payload.get("sid")
    if not user_id or not session_id:
        return None
    auth_session = db.query(AuthSession).filter(AuthSession.id == session_id).first()
    now = datetime.now(timezone.utc)
    if (
        auth_session is None
        or auth_session.user_id != user_id
        or auth_session.revoked_at is not None
        or auth_session.expires_at.replace(tzinfo=timezone.utc) <= now
    ):
        return None
    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active or not user.is_verified:
        return None
    return user


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    auth_header = request.headers.get("authorization")

    if auth_header:
        scheme, _, value = auth_header.partition(" ")
        token_value = value.strip()
        if scheme.lower() == "bearer" and token_value:
            user = get_user_by_token(db, token_value)
            if user is not None:
                return user
    if not auth_header:
        access_cookie = request.cookies.get("access_token")
        if access_cookie:
            user = get_user_by_token(db, access_cookie)
            if user is not None:
                return user

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required")


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != UserRole.ADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="admin access required")
    return current_user
