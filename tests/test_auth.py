from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.enums import ProcessingStatus, UserRole, Verdict
from app.core.config import settings
from app.core.security import hash_password
import app.api.auth as auth_api
import app.db.session as db_session
from app.db.base import Base
from app.db.models import Submission, User  # noqa: F401
from app.db.session import get_db

# Use a shared in-memory SQLite database across all requests for isolated auth testing.
db_session.engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
db_session.SessionLocal = sessionmaker(bind=db_session.engine, autoflush=False, expire_on_commit=False)
Base.metadata.create_all(bind=db_session.engine)

from app.main import RATE_LIMIT_BUCKETS, app


def override_get_db():
    db = db_session.SessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)


def _create_user(email: str, role: UserRole) -> None:
    db = db_session.SessionLocal()
    try:
        db.add(User(email=email, password_hash=hash_password("StrongPassword123"), role=role))
        db.commit()
    finally:
        db.close()


def test_register_login_and_profile(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    response = client.post(
        "/auth/register",
        json={"email": "alice@example.com", "password": "StrongPassword123"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["email"] == "alice@example.com"
    assert body["role"] == "USER"

    unverified_login = client.post(
        "/auth/login",
        json={"email": "alice@example.com", "password": "StrongPassword123"},
    )
    assert unverified_login.status_code == 403
    old_verification_token = email_sink.latest_token()
    resent = client.post("/auth/verification/resend", json={"email": "alice@example.com"})
    assert resent.status_code == 202
    assert client.get("/auth/verify-email", params={"token": old_verification_token}).status_code == 400
    verified = client.get("/auth/verify-email", params={"token": email_sink.latest_token()})
    assert verified.status_code == 200

    login_response = client.post(
        "/auth/login",
        json={"email": "alice@example.com", "password": "StrongPassword123"},
    )
    assert login_response.status_code == 200, login_response.text
    token = login_response.json()["access_token"]

    profile = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert profile.status_code == 200, profile.text
    assert profile.json()["email"] == "alice@example.com"
    assert login_response.json()["session_id"]


def test_registration_rejects_spaces_and_symbols_in_password():
    for password in ("Strong Password123", "Strong-Password123", "Strong_Password123", "Strong!Password123", "StröngPassword123"):
        response = client.post(
            "/auth/register",
            json={"email": f"password-{len(password)}-{password.isascii()}@example.com", "password": password},
        )
        assert response.status_code == 422, password


def test_resend_confirmation_controls_start_hidden_and_exist_after_registration(email_sink):
    login_page = client.get("/login").text
    register_page = client.get("/register").text
    assert 'data-action="resend-verification" hidden' in login_page
    assert 'data-action="resend-verification" hidden' in register_page
    assert 'data-form="verification-resend"' in register_page
    assert 'pattern="[A-Za-z0-9]+"' in register_page

    registered = client.post(
        "/auth/register",
        json={"email": "resend-after-first@example.com", "password": "StrongPassword123"},
    )
    assert registered.status_code == 201
    assert email_sink.messages[-1]["recipient"] == "resend-after-first@example.com"


def test_browser_login_uses_httponly_cookies_and_logout_revokes_session():
    RATE_LIMIT_BUCKETS.clear()
    _create_user("browser@example.com", UserRole.USER)
    assert 'data-form="verification-resend"' in client.get("/login").text
    response = client.post(
        "/auth/browser/login",
        json={"email": "browser@example.com", "password": "StrongPassword123"},
    )
    assert response.status_code == 200, response.text
    set_cookie = response.headers.get_list("set-cookie")
    assert any("access_token=" in value and "httponly" in value.lower() for value in set_cookie)
    assert any("refresh_token=" in value and "httponly" in value.lower() for value in set_cookie)

    profile = client.get("/auth/me")
    assert profile.status_code == 200, profile.text
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200 and 'data-form="submission"' in dashboard.text
    assert '<p class="eyebrow">Recent</p><h2>Ваші дані</h2>' in dashboard.text
    assert 'class="listing-url-field"' in dashboard.text
    assert 'class="field-hint listing-url-hint"' in dashboard.text
    assert 'class="description-field"' in dashboard.text
    assert 'name="listing_url"' in dashboard.text
    assert client.get("/history").status_code == 200
    report_page = client.get("/report/00000000-0000-4000-8000-000000000001")
    assert report_page.status_code == 200
    summary_section = report_page.text.split('data-report-summary', 1)[1].split('</section>', 1)[0]
    risk_section = report_page.text.split('data-aggregate-details', 1)[1].split('</section>', 1)[0]
    assert 'data-module-results' not in summary_section
    assert 'data-risk-spans' not in summary_section
    assert 'data-module-results' in risk_section
    assert 'data-risk-spans' in risk_section
    assert 'data-report-description' in report_page.text
    assert client.get("/service/api-keys").status_code == 404
    assert client.get("/moderation", follow_redirects=False).status_code == 303
    logged_out = client.post("/auth/browser/logout")
    assert logged_out.status_code == 204
    assert client.get("/auth/me").status_code == 401
    client.cookies.clear()


def test_admin_browser_navigation_exposes_moderation_page():
    RATE_LIMIT_BUCKETS.clear()
    _create_user("admin-page@example.com", UserRole.ADMIN)
    login_response = client.post(
        "/auth/browser/login",
        json={"email": "admin-page@example.com", "password": "StrongPassword123"},
    )
    assert login_response.status_code == 200
    moderation = client.get("/moderation")
    assert moderation.status_code == 200
    assert 'data-moderation-queue' in moderation.text
    admin = client.get("/admin")
    assert admin.status_code == 200
    assert 'data-admin-config' in admin.text
    assert 'data-admin-users' in admin.text
    assert 'data-admin-ops' in admin.text
    assert 'data-training-samples' not in admin.text
    assert "Навчальні приклади" not in admin.text
    client.post("/auth/browser/logout")
    client.cookies.clear()


def test_admin_route_uses_jwt_and_api_keys_are_not_supported():
    RATE_LIMIT_BUCKETS.clear()
    _create_user("admin@example.com", UserRole.ADMIN)

    login_response = client.post(
        "/auth/login",
        json={"email": "admin@example.com", "password": "StrongPassword123"},
    )
    assert login_response.status_code == 200, login_response.text
    token = login_response.json()["access_token"]

    admin_route = client.get("/auth/admin", headers={"Authorization": f"Bearer {token}"})
    assert admin_route.status_code == 200, admin_route.text

    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert client.get("/auth/me", headers={"x-api-key": "obsolete-key"}).status_code == 401
    assert client.post("/auth/api-keys", headers={"Authorization": f"Bearer {token}"}).status_code == 404


def test_admin_can_manage_runtime_config_and_view_system_stats():
    RATE_LIMIT_BUCKETS.clear()
    _create_user("runtime-admin@example.com", UserRole.ADMIN)
    _create_user("runtime-user@example.com", UserRole.USER)
    admin_token = client.post(
        "/auth/login",
        json={"email": "runtime-admin@example.com", "password": "StrongPassword123"},
    ).json()["access_token"]
    user_token = client.post(
        "/auth/login",
        json={"email": "runtime-user@example.com", "password": "StrongPassword123"},
    ).json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    user_headers = {"Authorization": f"Bearer {user_token}"}

    initial = client.get("/auth/admin/config", headers=admin_headers)
    assert initial.status_code == 200
    assert initial.json()["nlp_weight"] == 0.4
    assert initial.json()["cv_weight"] == 0.35
    assert initial.json()["metadata_behavior_weight"] == 0.25
    assert initial.json()["safe_threshold"] == 0.35
    assert initial.json()["behavior_high_submissions_per_day"] == 25
    assert initial.json()["behavior_same_author_listings_per_24h_threshold"] == 5
    assert initial.json()["behavior_same_author_listings_weight"] == 0.15
    assert initial.json()["nlp_suspicious_threshold"] == 0.65
    assert initial.json()["nlp_dangerous_threshold"] == 0.8
    assert client.get("/auth/admin/config", headers=user_headers).status_code == 403

    invalid = client.patch(
        "/auth/admin/config",
        json={
            "nlp_weight": 0.6,
            "cv_weight": 0.3,
            "metadata_behavior_weight": 0.2,
            "safe_threshold": 0.3,
            "suspicious_threshold": 0.7,
        },
        headers=admin_headers,
    )
    assert invalid.status_code == 422

    updated = client.patch(
        "/auth/admin/config",
        json={
            "nlp_weight": 0.5,
            "cv_weight": 0.25,
            "metadata_behavior_weight": 0.25,
            "safe_threshold": 0.25,
            "suspicious_threshold": 0.75,
            "behavior_high_submissions_per_day": 22,
            "behavior_same_author_listings_per_24h_threshold": 6,
            "behavior_same_author_listings_weight": 0.2,
            "cv_title_image_mismatch_logit_threshold": -14.0,
        },
        headers=admin_headers,
    )
    assert updated.status_code == 200
    assert updated.json()["nlp_weight"] == 0.5
    assert updated.json()["updated_at"]
    assert client.get("/auth/admin/config", headers=admin_headers).json()["safe_threshold"] == 0.25
    updated_config = client.get("/auth/admin/config", headers=admin_headers).json()
    assert updated_config["behavior_high_submissions_per_day"] == 22
    assert updated_config["behavior_same_author_listings_per_24h_threshold"] == 6
    assert updated_config["behavior_same_author_listings_weight"] == 0.2
    assert updated_config["cv_title_image_mismatch_logit_threshold"] == -14.0
    history = client.get("/auth/admin/config/history", headers=admin_headers)
    assert history.status_code == 200
    assert history.json()[0]["changed_by"] == "runtime-admin@example.com"
    assert history.json()[0]["config"]["safe_threshold"] == 0.25
    assert history.json()[0]["config"]["behavior_high_submissions_per_day"] == 22
    assert client.get("/auth/admin/config/history", headers=user_headers).status_code == 403
    user_stats = client.get("/auth/admin/stats", headers=admin_headers).json()["users"]
    assert user_stats["total"] >= 2
    assert user_stats["active"] >= 2
    assert client.get("/auth/admin/stats", headers=user_headers).status_code == 403


def test_admin_can_view_worker_queue_status(monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    _create_user("ops-admin@example.com", UserRole.ADMIN)
    token = client.post(
        "/auth/login",
        json={"email": "ops-admin@example.com", "password": "StrongPassword123"},
    ).json()["access_token"]

    class FakeInspector:
        def stats(self):
            return {"worker@local": {}}

        def active(self):
            return {"worker@local": [{"id": "task-1"}]}

        def reserved(self):
            return {"worker@local": [{"id": "task-2"}, {"id": "task-3"}]}

        def active_queues(self):
            return {"worker@local": [{"name": "celery"}]}

    monkeypatch.setattr("app.api.auth.celery_app.control.inspect", lambda timeout: FakeInspector())
    response = client.get("/auth/admin/ops", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json() == {
        "worker_status": "available",
        "workers": 1,
        "active_tasks": 1,
        "reserved_tasks": 2,
        "queues": ["celery"],
    }


def test_admin_can_label_and_export_training_samples():
    RATE_LIMIT_BUCKETS.clear()
    _create_user("training-admin@example.com", UserRole.ADMIN)
    _create_user("training-user@example.com", UserRole.USER)
    admin_token = client.post(
        "/auth/login",
        json={"email": "training-admin@example.com", "password": "StrongPassword123"},
    ).json()["access_token"]
    user_token = client.post(
        "/auth/login",
        json={"email": "training-user@example.com", "password": "StrongPassword123"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {admin_token}"}
    user_headers = {"Authorization": f"Bearer {user_token}"}

    db = db_session.SessionLocal()
    try:
        owner = db.query(User).filter(User.email == "training-user@example.com").one()
        submission = Submission(
            user_id=str(owner.id),
            title="Verified item",
            description="Local pickup and inspection are available.",
            contact_email=owner.email,
            status=ProcessingStatus.COMPLETED,
            verdict=Verdict.SUSPICIOUS,
        )
        db.add(submission)
        db.commit()
        submission_id = str(submission.id)
    finally:
        db.close()

    candidate = client.get("/auth/admin/training-samples", headers=headers)
    assert candidate.status_code == 200
    assert candidate.json()[0]["label"] is None
    denied = client.get("/auth/admin/training-samples", headers=user_headers)
    assert denied.status_code == 403

    labeled = client.put(
        f"/auth/admin/training-samples/{submission_id}",
        json={"label": "legitimate", "note": "Manual verification"},
        headers=headers,
    )
    assert labeled.status_code == 200
    exported = client.get("/auth/admin/training-samples/export.jsonl", headers=headers)
    assert exported.status_code == 200
    exported_row = __import__("json").loads(exported.text.splitlines()[0])
    assert exported_row["label"] == "legitimate"
    assert exported_row["label_id"] == 0
    assert exported_row["text"].startswith("Verified item")

    removed = client.delete(f"/auth/admin/training-samples/{submission_id}", headers=headers)
    assert removed.status_code == 204


def test_registration_cannot_assign_roles_or_use_refresh_tokens(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    escalated_registration = client.post(
        "/auth/register",
        json={"email": "attacker@example.com", "password": "StrongPassword123", "role": "ADMIN"},
    )
    assert escalated_registration.status_code == 422

    registration = client.post(
        "/auth/register",
        json={"email": "regular@example.com", "password": "StrongPassword123"},
    )
    assert registration.status_code == 201
    verification = client.get("/auth/verify-email", params={"token": email_sink.latest_token()})
    assert verification.status_code == 200
    tokens = client.post(
        "/auth/login",
        json={"email": "regular@example.com", "password": "StrongPassword123"},
    ).json()
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['refresh_token']}"})
    assert response.status_code == 401

    sessions = client.get("/auth/sessions", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert sessions.status_code == 200
    assert len(sessions.json()) == 1
    refreshed = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 200
    assert refreshed.json()["refresh_token"] != tokens["refresh_token"]
    assert client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    logged_out = client.post("/auth/logout", headers={"Authorization": f"Bearer {refreshed.json()['access_token']}"})
    assert logged_out.status_code == 204
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}).status_code == 401


def test_password_recovery_is_one_time_and_revokes_sessions(email_sink, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    _create_user("recover@example.com", UserRole.USER)
    login = client.post(
        "/auth/login",
        json={"email": "recover@example.com", "password": "StrongPassword123"},
    ).json()

    requested = client.post("/auth/password/forgot", json={"email": "recover@example.com"})
    assert requested.status_code == 202
    first_reset_token = email_sink.latest_token()
    early_request = client.post("/auth/password/forgot", json={"email": "recover@example.com"})
    assert early_request.status_code == 202
    assert len(email_sink.messages) == 1

    resend_time = auth_api._now() + timedelta(seconds=61)
    monkeypatch.setattr(auth_api, "_now", lambda: resend_time)
    requested_again = client.post("/auth/password/forgot", json={"email": "recover@example.com"})
    assert requested_again.status_code == 202
    assert email_sink.latest_token() != first_reset_token

    reset_token = email_sink.latest_token()
    reset_form = client.get("/auth/password/reset", params={"token": reset_token})
    assert reset_form.status_code == 200
    assert "Новий пароль" in reset_form.text
    assert 'pattern="[A-Za-z0-9]+"' in reset_form.text
    assert 'data-language-toggle' in reset_form.text
    invalid_reset = client.post(
        "/auth/password/reset",
        json={"token": reset_token, "new_password": "New-StrongPassword456"},
    )
    assert invalid_reset.status_code == 422
    reset = client.post(
        "/auth/password/reset",
        json={"token": reset_token, "new_password": "NewStrongPassword456"},
    )
    assert reset.status_code == 200
    assert client.post(
        "/auth/password/reset",
        json={"token": reset_token, "new_password": "AnotherStrongPassword789"},
    ).status_code == 400
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {login['access_token']}"}).status_code == 401
    assert client.post(
        "/auth/login",
        json={"email": "recover@example.com", "password": "StrongPassword123"},
    ).status_code == 401
    assert client.post(
        "/auth/login",
        json={"email": "recover@example.com", "password": "NewStrongPassword456"},
    ).status_code == 200


def test_password_reset_token_expires_at_configured_deadline(email_sink, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    _create_user("reset-expiry@example.com", UserRole.USER)
    issued_at = auth_api._now()
    monkeypatch.setattr(auth_api, "_now", lambda: issued_at)

    requested = client.post("/auth/password/forgot", json={"email": "reset-expiry@example.com"})
    assert requested.status_code == 202
    reset_token = email_sink.latest_token()

    monkeypatch.setattr(
        auth_api,
        "_now",
        lambda: issued_at + timedelta(minutes=settings.password_reset_ttl_minutes),
    )
    expired_reset = client.post(
        "/auth/password/reset",
        json={"token": reset_token, "new_password": "NewStrongPassword456"},
    )
    assert expired_reset.status_code == 400
    assert expired_reset.json()["detail"] == "invalid or expired reset link"


def test_user_can_revoke_a_remote_session():
    RATE_LIMIT_BUCKETS.clear()
    _create_user("sessions@example.com", UserRole.USER)
    first_login = client.post(
        "/auth/login",
        json={"email": "sessions@example.com", "password": "StrongPassword123"},
    ).json()
    second_login = client.post(
        "/auth/login",
        json={"email": "sessions@example.com", "password": "StrongPassword123"},
    ).json()

    headers = {"Authorization": f"Bearer {first_login['access_token']}"}
    usage = client.get("/auth/usage", headers=headers)
    assert usage.status_code == 200
    assert usage.json()["used"] == 0
    assert usage.json()["limit"] == 100
    account = client.get("/account", headers=headers)
    assert account.status_code == 200
    assert 'data-account-sessions' in account.text
    assert 'data-account-usage' in account.text
    sessions = client.get("/auth/sessions", headers=headers)
    assert sessions.status_code == 200
    assert len(sessions.json()) == 2
    remote_session = next(item for item in sessions.json() if item["id"] == second_login["session_id"])

    revoked = client.delete(f"/auth/sessions/{remote_session['id']}", headers=headers)
    assert revoked.status_code == 204
    assert client.get(
        "/auth/me", headers={"Authorization": f"Bearer {second_login['access_token']}"}
    ).status_code == 401
    assert client.get("/auth/me", headers=headers).status_code == 200


def test_brute_force_lockout_and_admin_block(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    _create_user("locked@example.com", UserRole.USER)
    for attempt in range(5):
        response = client.post(
            "/auth/login",
            json={"email": "locked@example.com", "password": "wrong-password"},
        )
        assert response.status_code == (429 if attempt == 4 else 401)
    assert client.post(
        "/auth/login",
        json={"email": "locked@example.com", "password": "StrongPassword123"},
    ).status_code == 429

    _create_user("admin-control@example.com", UserRole.ADMIN)
    admin_login = client.post(
        "/auth/login",
        json={"email": "admin-control@example.com", "password": "StrongPassword123"},
    ).json()
    user = client.get("/auth/admin/users", headers={"Authorization": f"Bearer {admin_login['access_token']}"})
    assert user.status_code == 200
    target = next(item for item in user.json() if item["email"] == "locked@example.com")
    blocked = client.patch(
        f"/auth/admin/users/{target['id']}",
        json={"is_active": False},
        headers={"Authorization": f"Bearer {admin_login['access_token']}"},
    )
    assert blocked.status_code == 200


def test_admin_cannot_assign_admin_role():
    RATE_LIMIT_BUCKETS.clear()
    _create_user("role-guard-admin@example.com", UserRole.ADMIN)
    _create_user("role-guard-target@example.com", UserRole.USER)
    token = client.post(
        "/auth/login",
        json={"email": "role-guard-admin@example.com", "password": "StrongPassword123"},
    ).json()["access_token"]
    target = next(
        user for user in client.get("/auth/admin/users", headers={"Authorization": f"Bearer {token}"}).json()
        if user["email"] == "role-guard-target@example.com"
    )

    response = client.patch(
        f"/auth/admin/users/{target['id']}",
        json={"role": "ADMIN"},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403
    assert client.get("/auth/admin/users", headers={"Authorization": f"Bearer {token}"}).json()
    db = db_session.SessionLocal()
    try:
        user = db.query(User).filter(User.id == target["id"]).one()
        assert user.role == UserRole.USER
    finally:
        db.close()


def test_rate_limit_blocks_abusive_requests():
    RATE_LIMIT_BUCKETS.clear()
    last_response = None
    for attempt in range(11):
        last_response = client.post("/auth/login", json={"email": "missing@example.com"})
        if attempt < 10:
            assert last_response.status_code == 422
    assert last_response is not None
    assert last_response.status_code == 429, last_response.text


def test_ip_rate_limit_allows_configured_marketplace_throughput():
    assert settings.rate_limit_ip_requests >= 100
    assert settings.rate_limit_requests == 60
    assert settings.login_rate_limit_requests == 10


def test_redis_rate_limit_uses_hashed_shared_keys(monkeypatch):
    import app.main as main_module

    RATE_LIMIT_BUCKETS.clear()
    monkeypatch.setattr(settings, "rate_limit_backend", "redis")
    calls = []

    class FakeRedis:
        async def eval(self, script, key_count, key, *args):
            calls.append((script, key_count, key, args))
            return 0 if len(calls) == 2 else 1

    monkeypatch.setattr(main_module, "rate_limit_redis", FakeRedis())
    response = client.post("/auth/login", json={"email": "missing@example.com"})
    assert response.status_code == 429
    assert len(calls) == 2
    assert all(call[1] == 1 and call[2].startswith("fraud:rate-limit:") for call in calls)
    assert "127.0.0.1" not in " ".join(call[2] for call in calls)
