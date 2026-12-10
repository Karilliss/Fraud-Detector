import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.enums import ProcessingStatus, UserRole, Verdict
from app.core.security import hash_password
import app.db.session as db_session
from app.db.base import Base
from app.db.models import ModerationRecord, Submission, User  # noqa: F401
from app.db.session import get_db
from app.workers.celery_app import celery_app

# Use a dedicated SQLite in-memory database for moderation workflow tests.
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


@pytest.fixture(autouse=True)
def run_tasks_in_test_process():
    previous_value = celery_app.conf.get("task_always_eager", False)
    celery_app.conf.task_always_eager = True
    yield
    celery_app.conf.task_always_eager = previous_value


def _register(email: str, email_sink, password: str = "StrongPassword123"):
    response = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert response.status_code == 201, response.text
    verified = client.get("/auth/verify-email", params={"token": email_sink.latest_token()})
    assert verified.status_code == 200, verified.text
    return response.json()


def _create_user(email: str, role: UserRole) -> None:
    db = db_session.SessionLocal()
    try:
        db.add(User(email=email, password_hash=hash_password("StrongPassword123"), role=role))
        db.commit()
    finally:
        db.close()


def _login(email: str, password: str = "StrongPassword123"):
    response = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_suspicious_and_dangerous_submissions_require_an_appeal():
    RATE_LIMIT_BUCKETS.clear()
    _create_user("queue-only-moderator@example.com", UserRole.MODERATOR)
    moderator_headers = {"Authorization": f"Bearer {_login('queue-only-moderator@example.com')['access_token']}"}
    with db_session.SessionLocal() as db:
        submissions = [
            Submission(title=f"Queue test {verdict.value}", description="Test", status=ProcessingStatus.COMPLETED, verdict=verdict)
            for verdict in (Verdict.SUSPICIOUS, Verdict.DANGEROUS)
        ]
        db.add_all(submissions)
        db.commit()
        submission_ids = {str(submission.id) for submission in submissions}

    queue = client.get("/moderation/queue", headers=moderator_headers)
    assert queue.status_code == 200
    assert submission_ids.isdisjoint(item["submission_id"] for item in queue.json())
    for submission_id in submission_ids:
        assert client.post(
            f"/moderation/submissions/{submission_id}/decision",
            json={"decision": "BLOCKED", "reason": "Без оскарження"},
            headers=moderator_headers,
        ).status_code == 409


def test_moderator_can_decide_and_history_is_stored(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    _create_user("moderator@example.com", UserRole.MODERATOR)
    _register("owner@example.com", email_sink)

    moderator_token = _login("moderator@example.com")["access_token"]
    owner_token = _login("owner@example.com")["access_token"]

    submission = client.post(
        "/submissions",
        json={
            "title": "Сміттєві оголошення",
            "description": "Терміново! Передоплата, переказ на карту, безкоштовно.",
            "contact_email": "owner@example.com",
            "metadata": {"fraud_score": 0.83},
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert submission.status_code == 202, submission.text
    submission_id = submission.json()["id"]

    for _ in range(20):
        detail = client.get(f"/submissions/{submission_id}", headers={"Authorization": f"Bearer {owner_token}"})
        if detail.status_code == 200 and detail.json()["status"] == "COMPLETED":
            break
        time.sleep(0.1)

    assert client.post(
        f"/submissions/{submission_id}/moderate",
        json={"decision": "BLOCKED", "reason": "Без оскарження"},
        headers={"Authorization": f"Bearer {moderator_token}"},
    ).status_code == 409
    assert client.post(
        f"/submissions/{submission_id}/appeals",
        json={"reason": "Прошу ручну перевірку."},
        headers={"Authorization": f"Bearer {owner_token}"},
    ).status_code == 201

    decision = client.post(
        f"/submissions/{submission_id}/moderate",
        json={"decision": "BLOCKED", "reason": "Підтверджено шахрайські ознаки"},
        headers={"Authorization": f"Bearer {moderator_token}"},
    )
    assert decision.status_code == 200, decision.text
    payload = decision.json()
    assert payload["decision"] == "BLOCKED"

    history = client.get(
        f"/submissions/{submission_id}/history",
        headers={"Authorization": f"Bearer {moderator_token}"},
    )
    assert history.status_code == 200, history.text
    rows = history.json()
    assert len(rows) >= 1
    assert rows[0]["decision"] == "BLOCKED"

    pdf_response = client.get(
        f"/submissions/{submission_id}/report.pdf",
        headers={"Authorization": f"Bearer {moderator_token}"},
    )
    assert pdf_response.status_code == 200, pdf_response.text
    assert pdf_response.headers["content-type"].startswith("application/pdf")
    assert pdf_response.content.startswith(b"%PDF")
    english_pdf_response = client.get(
        f"/submissions/{submission_id}/report.pdf?lang=en",
        headers={"Authorization": f"Bearer {moderator_token}"},
    )
    assert english_pdf_response.status_code == 200
    assert english_pdf_response.content.startswith(b"%PDF")
    assert client.get(
        f"/submissions/{submission_id}/report.pdf?lang=de",
        headers={"Authorization": f"Bearer {moderator_token}"},
    ).status_code == 422


def test_appeal_queue_information_request_and_human_decision(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    _create_user("appeal-moderator@example.com", UserRole.MODERATOR)
    _create_user("appeal-admin@example.com", UserRole.ADMIN)
    _register("appeal-owner@example.com", email_sink)
    moderator_token = _login("appeal-moderator@example.com")["access_token"]
    owner_token = _login("appeal-owner@example.com")["access_token"]
    owner_headers = {"Authorization": f"Bearer {owner_token}"}
    moderator_headers = {"Authorization": f"Bearer {moderator_token}"}
    admin_headers = {"Authorization": f"Bearer {_login('appeal-admin@example.com')['access_token']}"}
    baseline_count = client.get("/moderation/count", headers=moderator_headers).json()["count"]
    assert client.get("/moderation/count", headers=owner_headers).status_code == 403

    created = client.post(
        "/submissions",
        json={
            "title": "Терміново! Передоплата",
            "description": "Переказ на карту, безкоштовно, сьогодні.",
            "contact_email": "appeal-owner@example.com",
        },
        headers=owner_headers,
    )
    assert created.status_code == 202, created.text
    submission_id = created.json()["id"]
    original = client.get(f"/submissions/{submission_id}", headers=owner_headers).json()
    assert original["status"] == "COMPLETED"
    assert original["verdict"] in {"SUSPICIOUS", "DANGEROUS"}

    queue_before_appeal = client.get("/moderation/queue", headers=moderator_headers)
    assert submission_id not in {item["submission_id"] for item in queue_before_appeal.json()}
    assert client.post(
        f"/moderation/submissions/{submission_id}/decision",
        json={"decision": "APPROVED", "reason": "Без запиту"},
        headers=moderator_headers,
    ).status_code == 409

    appeal = client.post(
        f"/submissions/{submission_id}/appeals",
        json={"reason": "Оголошення помилково визначено підозрілим."},
        headers=owner_headers,
    )
    assert appeal.status_code == 201, appeal.text
    assert client.get("/moderation/count", headers=moderator_headers).json()["count"] == baseline_count + 1
    assert client.get("/moderation/count", headers=admin_headers).json()["count"] == baseline_count + 1
    assert client.post(
        f"/submissions/{submission_id}/appeals",
        json={"reason": "Повторна скарга"},
        headers=owner_headers,
    ).status_code == 409

    queue = client.get("/moderation/queue", headers=moderator_headers)
    assert queue.status_code == 200
    case = next(item for item in queue.json() if item["submission_id"] == submission_id)
    assert case["source"] == "APPEAL"
    requested = client.post(
        f"/moderation/appeals/{appeal.json()['id']}/request-info",
        json={"question": "Надайте підтвердження ціни."},
        headers=moderator_headers,
    )
    assert requested.status_code == 200
    response = client.post(
        f"/submissions/{submission_id}/appeal-response",
        json={"response": "Ціна вказана в рахунку."},
        headers=owner_headers,
    )
    assert response.status_code == 200
    updated_queue = client.get("/moderation/queue", headers=moderator_headers).json()
    updated_case = next(item for item in updated_queue if item["submission_id"] == submission_id)
    assert updated_case["appeal"]["user_response"] == "Ціна вказана в рахунку."

    decision = client.post(
        f"/moderation/submissions/{submission_id}/decision",
        json={"decision": "APPROVED", "reason": "Дані перевірено."},
        headers=moderator_headers,
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["final_verdict"] == "SAFE"
    assert decision.json()["automated_verdict"] == original["verdict"]
    assert client.get("/moderation/count", headers=moderator_headers).json()["count"] == baseline_count
    assert client.get("/moderation/count", headers=admin_headers).json()["count"] == baseline_count

    report = client.get(f"/submissions/{submission_id}/report", headers=owner_headers)
    assert report.status_code == 200
    assert report.json()["description"] == "Переказ на карту, безкоштовно, сьогодні."
    assert report.json()["moderator_decision"]["decision"] == "APPROVED"
    assert report.json()["appeal"]["user_response"] == "Ціна вказана в рахунку."
    assert set(report.json()["analysis_results"]["modules"]) == {"nlp", "cv", "metadata_behavior"}
    assert report.json()["fraud_score"] == original["fraud_score"]
    events = client.get(f"/submissions/{submission_id}/history", headers=owner_headers).json()
    assert {event["event_type"] for event in events} == {"APPEAL", "MODERATION_DECISION"}
