from __future__ import annotations

import html
import json
import math
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.enums import ProcessingStatus, UserRole
from app.core.security import (
    ACCESS_TOKEN_TTL_MINUTES,
    REFRESH_TOKEN_TTL_MINUTES,
    create_token,
    decode_token,
    get_current_user,
    hash_password,
    hash_token,
    require_admin,
    verify_password,
)
from app.core.config import settings
from app.core.mailer import send_email
from app.db.models import Appeal, AuthSession, AuthToken, FraudScoreConfigHistory, Submission, SystemSetting, TrainingSample, User
from app.db.session import get_db
from app.core.runtime_config import FRAUD_SCORE_CONFIG_KEY, load_fraud_score_config, save_fraud_score_config
from app.workers.celery_app import celery_app
import logging
import secrets
import smtplib
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(..., min_length=8, max_length=72)

    @field_validator("password")
    @classmethod
    def validate_password_characters(cls, value: str) -> str:
        if not value.isascii() or not value.isalnum():
            raise ValueError("password must contain ASCII letters and digits only")
        return value


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., max_length=72)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=1)


class EmailRequest(BaseModel):
    email: EmailStr


class PasswordResetRequest(BaseModel):
    token: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8, max_length=72)

    @field_validator("new_password")
    @classmethod
    def validate_password_characters(cls, value: str) -> str:
        if not value.isascii() or not value.isalnum():
            raise ValueError("password must contain ASCII letters and digits only")
        return value


class AdminUserUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: UserRole | None = None
    is_active: bool | None = None


class AdminFraudScoreConfig(BaseModel):
    nlp_weight: float = Field(..., ge=0, le=1)
    cv_weight: float = Field(..., ge=0, le=1)
    metadata_behavior_weight: float = Field(..., ge=0, le=1)
    safe_threshold: float = Field(..., ge=0, le=1)
    suspicious_threshold: float = Field(..., ge=0, le=1)
    nlp_suspicious_threshold: float = Field(0.65, ge=0, le=1)
    nlp_dangerous_threshold: float = Field(0.8, ge=0, le=1)
    behavior_new_account_days: int = Field(7, ge=1, le=3650)
    behavior_elevated_submissions_per_hour: int = Field(5, ge=1, le=1000)
    behavior_burst_submissions_per_hour: int = Field(10, ge=1, le=1000)
    behavior_high_submissions_per_day: int = Field(25, ge=1, le=10000)
    behavior_same_author_listings_per_24h_threshold: int = Field(5, ge=1, le=10000)
    behavior_same_author_listings_weight: float = Field(0.15, ge=0, le=1)
    behavior_repeat_interval_minutes: float = Field(2, ge=0, le=1440)
    behavior_active_sessions_threshold: int = Field(6, ge=1, le=1000)
    cv_text_image_mismatch_logit_threshold: float = Field(-13, ge=-100, le=0)
    cv_title_image_mismatch_logit_threshold: float = Field(-12.5, ge=-100, le=0)
    nlp_urgency_weight: float = Field(0.25, ge=0, le=1)
    nlp_prepayment_weight: float = Field(0.4, ge=0, le=1)
    nlp_off_platform_contact_weight: float = Field(0.3, ge=0, le=1)
    nlp_title_contact_weight: float = Field(0.2, ge=0, le=1)
    nlp_template_text_weight: float = Field(0.15, ge=0, le=1)
    cv_editing_software_weight: float = Field(0.25, ge=0, le=1)
    cv_known_fraud_photo_weight: float = Field(0.5, ge=0, le=1)
    cv_ocr_payment_weight: float = Field(0.45, ge=0, le=1)
    cv_ocr_contact_weight: float = Field(0.35, ge=0, le=1)
    cv_stock_watermark_weight: float = Field(0.15, ge=0, le=1)
    cv_duplicate_media_weight: float = Field(0.3, ge=0, le=1)
    cv_text_image_mismatch_weight: float = Field(0.25, ge=0, le=1)

    @model_validator(mode="after")
    def validate_fraud_score_config(self):
        weights = (self.nlp_weight, self.cv_weight, self.metadata_behavior_weight)
        if not all(math.isfinite(float(value)) for value in self.model_dump().values()):
            raise ValueError("FraudScore values must be finite")
        if not math.isclose(sum(weights), 1.0, abs_tol=1e-6):
            raise ValueError("FraudScore weights must sum to 1")
        if self.safe_threshold >= self.suspicious_threshold:
            raise ValueError("safe_threshold must be lower than suspicious_threshold")
        if self.nlp_suspicious_threshold >= self.nlp_dangerous_threshold:
            raise ValueError("nlp_suspicious_threshold must be lower than nlp_dangerous_threshold")
        if self.behavior_burst_submissions_per_hour < self.behavior_elevated_submissions_per_hour:
            raise ValueError("burst submission threshold must be at least the elevated threshold")
        return self


class TrainingSampleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: Literal["fraud", "legitimate"]
    note: str | None = Field(default=None, max_length=1000)


def _mail_error(exc: Exception) -> HTTPException:
    logger.warning("Authentication email delivery failed: %s", type(exc).__name__)
    return HTTPException(status_code=503, detail="email delivery temporarily unavailable")


def _now() -> datetime:
    return datetime.now(timezone.utc)


PASSWORD_RESET_COOLDOWN_SECONDS = 60


def _is_expired(value: datetime) -> bool:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value <= _now()


def _create_one_time_token(db: Session, user: User, purpose: str, expires_at: datetime) -> str:
    raw_token = secrets.token_urlsafe(32)
    db.query(AuthToken).filter(
        AuthToken.user_id == str(user.id), AuthToken.purpose == purpose, AuthToken.used_at.is_(None)
    ).update({AuthToken.used_at: _now()}, synchronize_session=False)
    db.add(AuthToken(user_id=str(user.id), purpose=purpose, token_hash=hash_token(raw_token), expires_at=expires_at))
    db.flush()
    return raw_token


def _send_token_email(user: User, subject: str, path: str, raw_token: str, expires_in: str) -> None:
    url = f"{settings.app_base_url.rstrip('/')}{path}?token={quote(raw_token)}"
    send_email(user.email, subject, f"Вітаємо! Перейдіть за посиланням: {url}\nТермін дії: {expires_in}.")


def _issue_session(db: Session, user: User, request: Request, session: AuthSession | None = None) -> dict[str, object]:
    now = _now()
    session_id = str(session.id) if session is not None else str(uuid.uuid4())
    refresh_token = create_token(
        str(user.id), user.role, "refresh", REFRESH_TOKEN_TTL_MINUTES, session_id=session_id
    )
    if session is None:
        session = AuthSession(
            id=session_id,
            user_id=str(user.id),
            refresh_token_hash=hash_token(refresh_token),
            expires_at=now + timedelta(minutes=REFRESH_TOKEN_TTL_MINUTES),
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent", "")[:512] or None,
        )
        db.add(session)
        db.flush()
    else:
        session.refresh_token_hash = hash_token(refresh_token)
        session.expires_at = now + timedelta(minutes=REFRESH_TOKEN_TTL_MINUTES)
    return {
        "access_token": create_token(str(user.id), user.role, "access", ACCESS_TOKEN_TTL_MINUTES, session_id=str(session.id)),
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_TTL_MINUTES * 60,
        "session_id": str(session.id),
        "user": {"id": str(user.id), "email": user.email, "role": user.role.value},
    }


def _access_session_id(request: Request) -> str | None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not value:
        value = request.cookies.get("access_token", "")
    if not value:
        return None
    try:
        claims = decode_token(value)
    except ValueError:
        return None
    return claims.get("sid") if claims.get("token_type") == "access" else None


def _set_browser_cookies(response: Response, tokens: dict[str, object]) -> None:
    response.set_cookie(
        "access_token",
        str(tokens["access_token"]),
        max_age=ACCESS_TOKEN_TTL_MINUTES * 60,
        httponly=True,
        secure=settings.auth_cookie_secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        "refresh_token",
        str(tokens["refresh_token"]),
        max_age=REFRESH_TOKEN_TTL_MINUTES * 60,
        httponly=True,
        secure=settings.auth_cookie_secure,
        samesite="lax",
        path="/auth/browser",
    )


def _clear_browser_cookies(response: Response) -> None:
    response.delete_cookie("access_token", path="/")
    response.delete_cookie("refresh_token", path="/auth/browser")


def _validated_auth_token(db: Session, raw_token: str, purpose: str) -> AuthToken | None:
    token = db.query(AuthToken).filter(AuthToken.token_hash == hash_token(raw_token)).with_for_update().first()
    if token is None or token.purpose != purpose or token.used_at is not None or _is_expired(token.expires_at):
        return None
    return token

@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest, db: Session = Depends(get_db)) -> dict[str, str]:
    normalized_email = payload.email.lower()
    if db.query(User).filter(User.email == normalized_email).first():
        raise HTTPException(status_code=409, detail="email already registered; use password recovery")

    user = User(
        email=normalized_email,
        password_hash=hash_password(payload.password),
        role=UserRole.USER,
        is_active=True,
        is_verified=False,
    )
    db.add(user)
    db.flush()
    token = _create_one_time_token(
        db, user, "EMAIL_VERIFICATION", _now() + timedelta(hours=settings.email_verification_ttl_hours)
    )
    db.commit()
    try:
        _send_token_email(
            user,
            "Підтвердження email",
            "/verify-email",
            token,
            f"{settings.email_verification_ttl_hours} годин",
        )
    except (OSError, smtplib.SMTPException) as exc:
        raise _mail_error(exc) from exc
    return {"id": str(user.id), "email": user.email, "role": user.role.value, "message": "check your email to activate your account"}


@router.get("/verify-email")
def verify_email(token: str, db: Session = Depends(get_db)) -> dict[str, str]:
    auth_token = _validated_auth_token(db, token, "EMAIL_VERIFICATION")
    user = db.query(User).filter(User.id == auth_token.user_id).first() if auth_token else None
    if auth_token is None or user is None:
        raise HTTPException(status_code=400, detail="invalid or expired verification link")
    user.is_verified = True
    user.email_verified_at = _now()
    auth_token.used_at = _now()
    db.commit()
    return {"message": "email verified; you can now sign in"}


@router.post("/verification/resend", status_code=status.HTTP_202_ACCEPTED)
def resend_verification(payload: EmailRequest, db: Session = Depends(get_db)) -> dict[str, str]:
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if user is not None and not user.is_verified and user.is_active:
        token = _create_one_time_token(db, user, "EMAIL_VERIFICATION", _now() + timedelta(hours=settings.email_verification_ttl_hours))
        db.commit()
        try:
            _send_token_email(user, "Підтвердження email", "/verify-email", token, f"{settings.email_verification_ttl_hours} годин")
        except (OSError, smtplib.SMTPException) as exc:
            raise _mail_error(exc) from exc
    return {"message": "if the account needs verification, a link has been sent"}


_DUMMY_PASSWORD_HASH = hash_password("not-a-real-user-password")


@router.post("/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, object]:
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    now = _now()
    if user is not None and user.locked_until is not None and not _is_expired(user.locked_until):
        raise HTTPException(status_code=429, detail="login temporarily locked")
    valid_password = verify_password(payload.password, user.password_hash) if user is not None else False
    if user is None or not valid_password:
        if user is None:
            verify_password(payload.password, _DUMMY_PASSWORD_HASH)
        else:
            user.failed_login_attempts += 1
            locked = user.failed_login_attempts >= settings.max_login_attempts
            if locked:
                user.failed_login_attempts = 0
                user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            db.commit()
            if locked:
                raise HTTPException(status_code=429, detail="login temporarily locked")
        raise HTTPException(status_code=401, detail="invalid credentials")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="account is disabled")
    if not user.is_verified:
        raise HTTPException(status_code=403, detail="email verification required")
    user.failed_login_attempts = 0
    user.locked_until = None
    db.flush()
    tokens = _issue_session(db, user, request)
    db.commit()
    return tokens


@router.post("/browser/login")
def browser_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, object]:
    tokens = login(payload, request, db)
    _set_browser_cookies(response, tokens)
    return {"user": tokens["user"], "expires_in": tokens["expires_in"]}


@router.post("/refresh")
def refresh_tokens(payload: RefreshRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, object]:
    try:
        claims = decode_token(payload.refresh_token)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="invalid refresh token") from exc
    if claims.get("token_type") != "refresh" or not claims.get("sid"):
        raise HTTPException(status_code=401, detail="invalid refresh token")
    session = db.query(AuthSession).filter(AuthSession.id == claims["sid"]).with_for_update().first()
    user = db.query(User).filter(User.id == claims.get("sub")).first()
    if (
        session is None or user is None or session.user_id != str(user.id) or session.revoked_at is not None
        or _is_expired(session.expires_at) or session.refresh_token_hash != hash_token(payload.refresh_token)
        or not user.is_active or not user.is_verified
    ):
        raise HTTPException(status_code=401, detail="invalid refresh token")
    tokens = _issue_session(db, user, request, session)
    db.commit()
    return tokens


@router.post("/browser/refresh")
def browser_refresh(request: Request, response: Response, db: Session = Depends(get_db)) -> dict[str, str]:
    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(status_code=401, detail="refresh session missing")
    tokens = refresh_tokens(RefreshRequest(refresh_token=refresh_token), request, db)
    _set_browser_cookies(response, tokens)
    return {"message": "session refreshed"}


@router.post("/password/forgot", status_code=status.HTTP_202_ACCEPTED)
def request_password_reset(payload: EmailRequest, db: Session = Depends(get_db)) -> dict[str, str]:
    user = db.query(User).filter(User.email == payload.email.lower()).with_for_update().first()
    if user is not None and user.is_active and user.is_verified:
        now = _now()
        latest_token = (
            db.query(AuthToken)
            .filter(AuthToken.user_id == str(user.id), AuthToken.purpose == "PASSWORD_RESET")
            .order_by(AuthToken.created_at.desc())
            .first()
        )
        if latest_token is not None:
            created_at = latest_token.created_at
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
            if (now - created_at).total_seconds() < PASSWORD_RESET_COOLDOWN_SECONDS:
                return {"message": "if the account exists, password recovery instructions have been sent"}

        token = _create_one_time_token(db, user, "PASSWORD_RESET", now + timedelta(minutes=settings.password_reset_ttl_minutes))
        db.commit()
        try:
            _send_token_email(user, "Відновлення пароля", "/auth/password/reset", token, f"{settings.password_reset_ttl_minutes} хвилин")
        except (OSError, smtplib.SMTPException) as exc:
            raise _mail_error(exc) from exc
    return {"message": "if the account exists, password recovery instructions have been sent"}


@router.get("/password/reset", response_class=HTMLResponse)
def password_reset_form(token: str) -> HTMLResponse:
        page = """<!doctype html>
<html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/static/styles.css?v=ui-20261210-01"><script src="/static/i18n.js?v=ui-20261210-02" defer></script>
<title>Відновлення пароля · Fraud Detector</title>
<body><header class="topbar public-shell"><div class="brand-block"><div class="brand-mark">FD</div><div><div class="brand-name">Fraud Detector</div><small>Перевірка оголошень</small></div></div><button class="locale-toggle" type="button" data-language-toggle aria-label="Перемкнути на англійську">EN</button></header><main class="shell page-content"><section class="panel auth-panel"><p class="eyebrow">Обліковий запис</p><h1>Відновлення пароля</h1>
<form id="reset-form" class="password-reset-form"><input id="reset-token" type="hidden" value="__TOKEN__">
<label class="password-field">Новий пароль <span class="password-input-wrap"><input id="new-password" type="password" minlength="8" maxlength="72" pattern="[A-Za-z0-9]+" title="Для пароля дозволені лише латинські літери (A-Z, a-z) і цифри (0-9). Пробіли та інші символи заборонені." required><button class="password-toggle" type="button" data-password-toggle="new-password" aria-controls="new-password" aria-label="Перемкнути видимість пароля" title="Перемкнути видимість пароля" aria-pressed="false"><svg class="ui-icon" data-password-icon="hidden" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 3l18 18M10.6 10.6a2 2 0 0 0 2.8 2.8M9.9 5.2A10.8 10.8 0 0 1 12 5c5.5 0 9 7 9 7a15.7 15.7 0 0 1-3.1 3.9M6.2 6.2C3.9 7.7 2 12 2 12s3.5 7 10 7a10.7 10.7 0 0 0 5.8-1.7" /></svg><svg class="ui-icon" data-password-icon="visible" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" hidden><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z" /><circle cx="12" cy="12" r="3" /></svg></button></span></label>
<button class="primary-button" type="submit">Змінити пароль</button></form><p id="result" class="form-message" role="status"></p></section></main>
<script>
document.getElementById('reset-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const response = await fetch('/auth/password/reset', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({token: document.getElementById('reset-token').value, new_password: document.getElementById('new-password').value})
    });
    const result = await response.json();
    const message = response.ok
        ? 'Пароль змінено. Увійдіть із новим паролем.'
        : result.detail || result.message;
    document.getElementById('result').textContent = message;
});
</script></body></html>"""
        return HTMLResponse(page.replace("__TOKEN__", html.escape(token, quote=True)))


@router.post("/password/reset")
def reset_password(payload: PasswordResetRequest, db: Session = Depends(get_db)) -> dict[str, str]:
    token = _validated_auth_token(db, payload.token, "PASSWORD_RESET")
    user = db.query(User).filter(User.id == token.user_id).first() if token else None
    if token is None or user is None or not user.is_active:
        raise HTTPException(status_code=400, detail="invalid or expired reset link")
    now = _now()
    user.password_hash = hash_password(payload.new_password)
    user.failed_login_attempts = 0
    user.locked_until = None
    token.used_at = now
    db.query(AuthSession).filter(AuthSession.user_id == str(user.id), AuthSession.revoked_at.is_(None)).update(
        {AuthSession.revoked_at: now}, synchronize_session=False
    )
    db.commit()
    return {"message": "password updated; sign in with the new password"}


@router.get("/sessions")
def list_sessions(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> list[dict[str, object]]:
    current_id = _access_session_id(request)
    sessions = db.query(AuthSession).filter(AuthSession.user_id == str(current_user.id)).all()
    return [{
        "id": item.id,
        "created_at": item.created_at.isoformat() if item.created_at else None,
        "expires_at": item.expires_at.isoformat(),
        "ip_address": item.ip_address,
        "user_agent": item.user_agent,
        "current": item.id == current_id,
        "active": item.revoked_at is None and not _is_expired(item.expires_at),
    } for item in sessions]


@router.get("/usage")
def get_usage(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, int | str]:
    now = _now()
    from app.api.submissions import quota_day_start
    day_start = quota_day_start(now)
    used = int(
        db.query(func.count(Submission.id))
        .filter(Submission.user_id == str(current_user.id), Submission.created_at >= day_start)
        .scalar()
        or 0
    )
    limit = settings.daily_submission_quota
    return {
        "used": used,
        "limit": limit,
        "remaining": max(0, limit - used),
        "resets_at": (day_start + timedelta(days=1)).isoformat(),
    }


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_session(session_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    session = db.query(AuthSession).filter(AuthSession.id == session_id, AuthSession.user_id == str(current_user.id)).first()
    if session is None:
        raise HTTPException(status_code=404, detail="session not found")
    session.revoked_at = _now()
    db.commit()
    return Response(status_code=204)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    session_id = _access_session_id(request)
    if session_id:
        session = db.query(AuthSession).filter(AuthSession.id == session_id, AuthSession.user_id == str(current_user.id)).first()
        if session is not None and session.revoked_at is None:
            session.revoked_at = _now()
            db.commit()
    return Response(status_code=204)


@router.post("/browser/logout", status_code=status.HTTP_204_NO_CONTENT)
def browser_logout(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    logout(request, current_user, db)
    _clear_browser_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me")
def get_me(current_user: User = Depends(get_current_user)) -> dict[str, str]:
    return {"id": str(current_user.id), "email": current_user.email, "role": current_user.role.value}


@router.get("/admin")
def get_admin(current_user: User = Depends(require_admin)) -> dict[str, str]:
    return {"id": str(current_user.id), "email": current_user.email, "role": current_user.role.value}


@router.get("/admin/users")
def list_users(current_user: User = Depends(require_admin), db: Session = Depends(get_db)) -> list[dict[str, object]]:
    users = db.query(User).order_by(User.created_at.desc()).all()
    return [{"id": str(u.id), "email": u.email, "role": u.role.value, "is_active": u.is_active,
             "is_verified": u.is_verified, "created_at": u.created_at.isoformat() if u.created_at else None} for u in users]


@router.patch("/admin/users/{user_id}")
def update_user(user_id: str, payload: AdminUserUpdateRequest, current_user: User = Depends(require_admin),
                db: Session = Depends(get_db)) -> dict[str, object]:
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail="user not found")
    if payload.role is None and payload.is_active is None:
        raise HTTPException(status_code=400, detail="no user changes provided")
    if payload.role == UserRole.ADMIN:
        raise HTTPException(status_code=403, detail="administrators cannot assign the ADMIN role")
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
        if not user.is_active:
            db.query(AuthSession).filter(AuthSession.user_id == str(user.id), AuthSession.revoked_at.is_(None)).update(
                {AuthSession.revoked_at: _now()}, synchronize_session=False
            )
    db.commit()
    return {"id": str(user.id), "email": user.email, "role": user.role.value, "is_active": user.is_active}


@router.get("/admin/config")
def get_admin_fraud_score_config(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    row = db.query(SystemSetting).filter(SystemSetting.key == FRAUD_SCORE_CONFIG_KEY).first()
    return {
        **load_fraud_score_config(db),
        "updated_at": row.updated_at.isoformat() if row and row.updated_at else None,
    }


@router.get("/admin/config/history")
def get_admin_fraud_score_config_history(
    limit: int = Query(20, ge=1, le=100),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    records = db.query(FraudScoreConfigHistory, User.email).outerjoin(
        User, User.id == FraudScoreConfigHistory.changed_by_user_id
    ).order_by(FraudScoreConfigHistory.created_at.desc()).limit(limit).all()
    return [
        {
            "changed_at": record.created_at.isoformat() if record.created_at else None,
            "changed_by": email,
            "config": record.value_json,
        }
        for record, email in records
    ]


@router.patch("/admin/config")
def update_admin_fraud_score_config(
    payload: AdminFraudScoreConfig,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    row = save_fraud_score_config(db, payload.model_dump(), str(current_user.id))
    return {**payload.model_dump(), "updated_at": row.updated_at.isoformat() if row.updated_at else None}


@router.get("/admin/stats")
def get_admin_stats(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    user_counts = {
        "total": int(db.query(func.count(User.id)).scalar() or 0),
        "active": int(db.query(func.count(User.id)).filter(User.is_active.is_(True)).scalar() or 0),
        "inactive": int(db.query(func.count(User.id)).filter(User.is_active.is_(False)).scalar() or 0),
    }
    user_counts["by_role"] = {
        role.value: int(count)
        for role, count in db.query(User.role, func.count(User.id)).group_by(User.role).all()
    }
    submission_counts = {
        status.value: int(count)
        for status, count in db.query(Submission.status, func.count(Submission.id)).group_by(Submission.status).all()
    }
    verdict_counts = {
        verdict.value: int(count)
        for verdict, count in db.query(Submission.verdict, func.count(Submission.id))
        .filter(Submission.verdict.is_not(None)).group_by(Submission.verdict).all()
    }
    return {
        "users": user_counts,
        "submissions": {
            "total": int(db.query(func.count(Submission.id)).scalar() or 0),
            "by_status": submission_counts,
            "by_verdict": verdict_counts,
        },
        "open_appeals": int(db.query(func.count(Appeal.id)).filter(Appeal.resolved_at.is_(None)).scalar() or 0),
    }


@router.get("/admin/ops")
def get_admin_ops(current_user: User = Depends(require_admin)) -> dict[str, object]:
    try:
        inspector = celery_app.control.inspect(timeout=1.0)
        worker_stats = inspector.stats() or {}
        active = inspector.active() or {}
        reserved = inspector.reserved() or {}
        active_queues = inspector.active_queues() or {}
        queue_names = sorted({
            str(queue.get("name"))
            for worker_queues in active_queues.values()
            for queue in worker_queues
            if isinstance(queue, dict) and queue.get("name")
        })
        return {
            "worker_status": "available" if worker_stats else "unavailable",
            "workers": len(worker_stats),
            "active_tasks": sum(len(tasks or []) for tasks in active.values()),
            "reserved_tasks": sum(len(tasks or []) for tasks in reserved.values()),
            "queues": queue_names,
        }
    except Exception as exc:
        logger.warning("Unable to inspect Celery workers: %s", type(exc).__name__)
        return {"worker_status": "unavailable", "workers": 0, "active_tasks": 0, "reserved_tasks": 0, "queues": []}


@router.get("/admin/training-samples")
def list_admin_training_samples(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, object]]:
    rows = (
        db.query(Submission, TrainingSample)
        .outerjoin(TrainingSample, TrainingSample.submission_id == Submission.id)
        .filter(Submission.status == ProcessingStatus.COMPLETED)
        .order_by(Submission.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [
        {
            "submission_id": str(submission.id),
            "title": submission.title,
            "description": submission.description,
            "verdict": submission.verdict.value if submission.verdict else None,
            "label": sample.label if sample else None,
            "note": sample.note if sample else None,
            "labeled_at": sample.updated_at.isoformat() if sample and sample.updated_at else None,
        }
        for submission, sample in rows
    ]


@router.put("/admin/training-samples/{submission_id}")
def label_training_sample(
    submission_id: str,
    payload: TrainingSampleRequest,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if submission is None:
        raise HTTPException(status_code=404, detail="submission not found")
    if submission.status != ProcessingStatus.COMPLETED:
        raise HTTPException(status_code=409, detail="only completed submissions can be labeled")
    sample = db.query(TrainingSample).filter(TrainingSample.submission_id == submission_id).with_for_update().first()
    if sample is None:
        sample = TrainingSample(submission_id=submission_id, label=payload.label, labeled_by=str(current_user.id))
        db.add(sample)
    sample.label = payload.label
    sample.note = payload.note
    sample.labeled_by = str(current_user.id)
    db.commit()
    db.refresh(sample)
    return {
        "submission_id": submission_id,
        "label": sample.label,
        "note": sample.note,
        "labeled_at": sample.updated_at.isoformat() if sample.updated_at else None,
    }


@router.delete("/admin/training-samples/{submission_id}", status_code=status.HTTP_204_NO_CONTENT)
def unlabel_training_sample(
    submission_id: str,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    sample = db.query(TrainingSample).filter(TrainingSample.submission_id == submission_id).first()
    if sample is None:
        raise HTTPException(status_code=404, detail="training label not found")
    db.delete(sample)
    db.commit()
    return Response(status_code=204)


@router.get("/admin/training-samples/export.jsonl")
def export_admin_training_samples(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    rows = (
        db.query(TrainingSample, Submission)
        .join(Submission, Submission.id == TrainingSample.submission_id)
        .order_by(TrainingSample.created_at.asc())
        .all()
    )
    payload = "".join(
        json.dumps(
            {
                "submission_id": str(submission.id),
                "text": "\n".join((submission.title, submission.description)),
                "label": sample.label,
                "label_id": int(sample.label == "fraud"),
                "source": "admin_review",
                "is_synthetic": False,
                "note": sample.note,
            },
            ensure_ascii=False,
        ) + "\n"
        for sample, submission in rows
    )
    return Response(
        content=payload.encode("utf-8"),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="reviewed-training-samples.jsonl"'},
    )


