import base64
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.db.session as db_session
from app.db.base import Base
from app.db.models import AuthSession, AuthToken, HiddenSubmissionHistory, ModerationRecord, Submission, User  # noqa: F401
from app.core.config import settings
from app.core.enums import ProcessingStatus, UserRole, Verdict
from app.api.submissions import _build_pdf_bytes, _register_unicode_pdf_fonts, _scoring_risk_factors
from app.db.models import SubmissionMedia
from app.db.models import User
from app.db.session import get_db
from app.modules.registry import analyzer_registry
from app.workers.celery_app import _analysis_context, celery_app, deliver_completion_webhook

# Use a shared in-memory SQLite database for isolated queue tests.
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


def _register(email: str, email_sink, password: str = "StrongPassword123"):
    response = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert response.status_code == 201, response.text
    verified = client.get("/auth/verify-email", params={"token": email_sink.latest_token()})
    assert verified.status_code == 200, verified.text
    return response.json()


def _login(email: str, password: str = "StrongPassword123"):
    response = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _image_payload(width: int = 640, height: int = 480, image_format: str = "PNG") -> dict[str, str]:
    buffer = BytesIO()
    Image.new("RGB", (width, height), color=(25, 100, 160)).save(buffer, format=image_format)
    image_bytes = buffer.getvalue()
    extension = "jpg" if image_format == "JPEG" else "png"
    return {
        "filename": f"listing.{extension}",
        "content_type": "image/jpeg" if image_format == "JPEG" else "image/png",
        "data": base64.b64encode(image_bytes).decode("ascii"),
    }


def _auth_headers(email: str, email_sink) -> dict[str, str]:
    _register(email, email_sink)
    token = _login(email)["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_submission_list_returns_newest_first(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    headers = _auth_headers("submission-order@example.com", email_sink)
    now = datetime.now(timezone.utc)
    db = db_session.SessionLocal()
    try:
        user = db.query(User).filter(User.email == "submission-order@example.com").one()
        db.add_all([
            Submission(user_id=str(user.id), title="Older", description="Test", created_at=now - timedelta(hours=1)),
            Submission(user_id=str(user.id), title="Newest", description="Test", created_at=now),
            Submission(user_id=str(user.id), title="Middle", description="Test", created_at=now - timedelta(minutes=30)),
        ])
        db.commit()
    finally:
        db.close()

    response = client.get("/submissions", headers=headers)
    assert response.status_code == 200
    assert [item["title"] for item in response.json()] == ["Newest", "Middle", "Older"]


def test_clear_history_hides_only_current_users_records_without_deleting_them(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    owner_headers = _auth_headers("history-owner@example.com", email_sink)
    other_headers = _auth_headers("history-other@example.com", email_sink)
    db = db_session.SessionLocal()
    try:
        owner = db.query(User).filter(User.email == "history-owner@example.com").one()
        other = db.query(User).filter(User.email == "history-other@example.com").one()
        owner_submissions = [
            Submission(user_id=str(owner.id), title=f"Listing {index}", description="History test")
            for index in range(2)
        ]
        other_submission = Submission(user_id=str(other.id), title="Other listing", description="History test")
        db.add_all([*owner_submissions, other_submission])
        db.commit()
        owner_submission_id = str(owner_submissions[0].id)
        owner_id = str(owner.id)
    finally:
        db.close()

    assert len(client.get("/submissions", headers=owner_headers).json()) == 2
    cleared = client.delete("/submissions/history/clear", headers=owner_headers)
    assert cleared.status_code == 200, cleared.text
    assert cleared.json() == {"hidden_count": 2}
    assert client.get("/submissions", headers=owner_headers).json() == []
    assert len(client.get("/submissions", headers=other_headers).json()) == 1
    assert client.get(f"/submissions/{owner_submission_id}", headers=owner_headers).status_code == 200

    db = db_session.SessionLocal()
    try:
        assert db.query(Submission).filter(Submission.user_id == owner_id).count() == 2
        assert db.query(HiddenSubmissionHistory).filter(HiddenSubmissionHistory.user_id == owner_id).count() == 2
    finally:
        db.close()


def test_admin_can_clear_only_their_own_history_view(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    _register("history-admin@example.com", email_sink)
    db = db_session.SessionLocal()
    try:
        admin = db.query(User).filter(User.email == "history-admin@example.com").one()
        admin.role = UserRole.ADMIN
        admin_submission = Submission(user_id=str(admin.id), title="Admin listing", description="History test")
        db.add(admin_submission)
        db.commit()
    finally:
        db.close()

    user_headers = _auth_headers("history-user@example.com", email_sink)
    db = db_session.SessionLocal()
    try:
        user = db.query(User).filter(User.email == "history-user@example.com").one()
        db.add(Submission(user_id=str(user.id), title="User listing", description="History test"))
        db.commit()
    finally:
        db.close()
    admin_headers = {"Authorization": f"Bearer {_login('history-admin@example.com')['access_token']}"}

    admin_history = client.get("/submissions", headers=admin_headers).json()
    assert any(item["title"] == "Admin listing" for item in admin_history)
    assert any(item["title"] == "User listing" for item in admin_history)
    cleared = client.delete("/submissions/history/clear", headers=admin_headers)
    assert cleared.status_code == 200, cleared.text
    assert cleared.json() == {"hidden_count": len(admin_history)}
    assert client.get("/submissions", headers=admin_headers).json() == []
    assert len(client.get("/submissions", headers=user_headers).json()) == 1


def test_pdf_uses_a_font_with_ukrainian_glyphs():
    from reportlab.pdfbase import pdfmetrics

    regular_font, _ = _register_unicode_pdf_fonts()
    registered_font = pdfmetrics.getFont(regular_font)
    sample = "Перевірка шахрайських оголошень"
    assert all(ord(character) in registered_font.face.charToGlyph for character in sample if character.isalpha())

    submission = SimpleNamespace(
        title=sample,
        status=ProcessingStatus.COMPLETED,
        verdict=Verdict.SUSPICIOUS,
        fraud_score=0.67,
        result_summary="Виявлено підозрілі ознаки.",
        analysis_results={"modules": {}},
    )
    pdf_bytes = _build_pdf_bytes(sample, submission, [])
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1000
    english_pdf = _build_pdf_bytes(sample, submission, [], lang="en")
    assert english_pdf.startswith(b"%PDF")
    assert len(english_pdf) > 1000


def test_report_filters_non_scoring_risk_factors():
    result = {
        "score": 0.3,
        "risk_factors": ["duplicate_media", "ai_generation_detector_signal", "missing_exif"],
        "details": {"images": [{"details": {"ai_generated_detector": {"score_weight": 0}}}]},
    }
    analysis = {"aggregator": {"weights": {"cv": 0.35}, "score": 0.4, "weighted_score": 0.4}}
    assert _scoring_risk_factors("cv", result, analysis) == ["missing_exif"]
    assert _scoring_risk_factors("cv", result, {"aggregator": {"weights": {"cv": 0}}}) == []
    result["details"]["images"][0]["details"]["ai_generated_detector"]["score_weight"] = 0.2
    assert _scoring_risk_factors("cv", result, analysis) == ["ai_generation_detector_signal", "missing_exif"]
    behavior = {"score": 0.2, "risk_factors": ["submission_burst", "reused_photo", "reused_listing_text"]}
    assert _scoring_risk_factors("metadata_behavior", behavior, analysis) == ["reused_listing_text"]
    mismatch = {"score": 0.0, "risk_factors": ["text_image_mismatch_signal"]}
    threshold_analysis = {"aggregator": {"weights": {"cv": 0}, "score": 0.36, "weighted_score": 0.2}}
    assert _scoring_risk_factors("cv", mismatch, threshold_analysis) == ["text_image_mismatch_signal"]


def test_pdf_contains_listing_description_and_only_scoring_factors(monkeypatch):
    drawn_lines = []

    class FakeCanvas:
        def __init__(self, buffer):
            self.buffer = buffer

        def setTitle(self, title):
            pass

        def setFont(self, font, size):
            pass

        def drawString(self, x, y, text):
            drawn_lines.append(text)

        def showPage(self):
            pass

        def save(self):
            self.buffer.write(b"%PDF-test")

    monkeypatch.setattr("app.api.submissions.canvas", SimpleNamespace(Canvas=FakeCanvas))
    monkeypatch.setattr("app.api.submissions._register_unicode_pdf_fonts", lambda: ("regular", "bold"))
    submission = SimpleNamespace(
        title="Listing",
        description="Перший рядок\nДругий рядок",
        status=ProcessingStatus.COMPLETED,
        verdict=Verdict.SUSPICIOUS,
        fraud_score=0.4,
        analysis_results={
            "aggregator": {"weights": {"cv": 0.35}},
            "modules": {
                "cv": {
                    "score": 0.2,
                    "risk_factors": ["duplicate_media", "ai_generation_detector_signal", "missing_exif"],
                    "details": {"images": [{"details": {"ai_generated_detector": {"score_weight": 0}}}]},
                },
            },
        },
    )

    assert _build_pdf_bytes("Listing", submission, []).startswith(b"%PDF")
    assert "Перший рядок" in drawn_lines and "Другий рядок" in drawn_lines
    assert any("missing_exif" in line for line in drawn_lines)
    assert not any("duplicate_media" in line or "ai_generation_detector_signal" in line for line in drawn_lines)


def test_submission_is_accepted_into_queue(email_sink, tmp_path, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    monkeypatch.setattr(settings, "media_storage_path", str(tmp_path))
    _register("submitter@example.com", email_sink)
    token = _login("submitter@example.com")["access_token"]

    submission = client.post(
        "/submissions",
        json={
            "title": "Продаю iPhone 14 Pro",
            "description": "Активний, без дефектів, продається зі всіма комплектами.",
            "contact_email": "owner@example.com",
            "metadata": {"source": "web"},
            "images": [_image_payload(), _image_payload(image_format="JPEG")],
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert submission.status_code == 202, submission.text
    payload = submission.json()
    assert payload["status"] == "PENDING"

    detail = client.get(f"/submissions/{payload['id']}", headers={"Authorization": f"Bearer {token}"})
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body["title"] == "Продаю iPhone 14 Pro"
    assert body["status"] in {"PENDING", "ANALYZING", "COMPLETED"}
    media_response = client.get(f"/submissions/{payload['id']}/media", headers={"Authorization": f"Bearer {token}"})
    assert media_response.status_code == 200
    media_items = media_response.json()
    assert len(media_items) == 2
    image_response = client.get(media_items[0]["url"], headers={"Authorization": f"Bearer {token}"})
    assert image_response.status_code == 200
    assert image_response.headers["content-type"] in {"image/png", "image/jpeg"}
    other_user_headers = _auth_headers("other-media-user@example.com", email_sink)
    assert client.get(media_items[0]["url"], headers=other_user_headers).status_code == 403
    db = db_session.SessionLocal()
    try:
        media_rows = db.query(SubmissionMedia).filter(SubmissionMedia.submission_id == payload["id"]).all()
        assert {media.content_type for media in media_rows} == {"image/png", "image/jpeg"}
        assert all(media.size_bytes > 0 for media in media_rows)
        assert all(media.width == 640 and media.height == 480 for media in media_rows)
        assert all((tmp_path / media.storage_key).is_file() for media in media_rows)
    finally:
        db.close()


def test_submission_imports_marketplace_title_description_and_image(email_sink, tmp_path, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    monkeypatch.setattr(settings, "media_storage_path", str(tmp_path))
    headers = _auth_headers("listing-import@example.com", email_sink)
    imported_image = _image_payload()
    requested_urls = []

    def fake_import(url):
        requested_urls.append(url)
        return {
            "title": "Imported marketplace listing",
            "description": "Imported product details",
            "images": [imported_image],
            "final_url": "https://www.olx.ua/item/1",
            "redirect_chain": [],
            "marketplace_author_hash": "a" * 64,
        }

    monkeypatch.setattr("app.api.submissions.fetch_listing_content", fake_import)
    response = client.post(
        "/submissions",
        json={"listing_url": "https://www.olx.ua/item/1", "metadata": {}},
        headers=headers,
    )

    assert response.status_code == 202, response.text
    assert requested_urls == ["https://www.olx.ua/item/1"]
    db = db_session.SessionLocal()
    try:
        submission = db.query(Submission).filter(Submission.id == response.json()["id"]).one()
        assert submission.title == "Imported marketplace listing"
        assert submission.description == "Imported product details"
        assert submission.contact_email is None
        assert submission.marketplace_author_hash == "a" * 64
        assert submission.metadata_json["listing_url_analysis"]["import_available"] is True
        assert db.query(SubmissionMedia).filter(SubmissionMedia.submission_id == submission.id).count() == 1
    finally:
        db.close()


def test_analysis_context_counts_same_marketplace_author_within_24_hours(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    owner_headers = _auth_headers("marketplace-author@example.com", email_sink)
    owner_token = owner_headers["Authorization"].removeprefix("Bearer ")
    owner_id = client.get("/auth/me", headers=owner_headers).json()["id"]
    author_hash = "b" * 64
    now = datetime.now(timezone.utc)
    db = db_session.SessionLocal()
    try:
        submissions = [
            Submission(
                user_id=owner_id,
                title=f"Marketplace listing {index}",
                description="A marketplace listing",
                marketplace_author_hash=author_hash,
                created_at=now - timedelta(hours=index),
            )
            for index in range(5)
        ]
        submissions.append(
            Submission(
                user_id=owner_id,
                title="Old marketplace listing",
                description="A listing outside the window",
                marketplace_author_hash=author_hash,
                created_at=now - timedelta(hours=25),
            )
        )
        db.add_all(submissions)
        db.commit()
        context = _analysis_context(db, str(submissions[0].id))
        assert context is not None
        assert context["behavior"]["marketplace_author_submissions_24h"] == 5
    finally:
        db.close()


def test_url_only_shortener_is_assessed_without_fetching_page(email_sink, tmp_path, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    monkeypatch.setattr(settings, "media_storage_path", str(tmp_path))
    headers = _auth_headers("short-url@example.com", email_sink)

    def reject_fetch(url):
        raise AssertionError("shortener must never be fetched")

    monkeypatch.setattr("app.api.submissions.fetch_listing_content", reject_fetch)
    response = client.post(
        "/submissions",
        json={"listing_url": "https://bit.ly/hidden-listing"},
        headers=headers,
    )

    assert response.status_code == 202, response.text
    db = db_session.SessionLocal()
    try:
        submission = db.query(Submission).filter(Submission.id == response.json()["id"]).one()
        assessment = submission.metadata_json["listing_url_analysis"]
        assert {"url_shortener", "listing_import_incomplete"}.issubset(assessment["risk_factors"])
        assert assessment["import_available"] is False
    finally:
        db.close()


def test_manual_details_with_unapproved_url_are_assessed_without_fetching(email_sink, tmp_path, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    monkeypatch.setattr(settings, "media_storage_path", str(tmp_path))
    headers = _auth_headers("manual-url@example.com", email_sink)

    def reject_fetch(url):
        raise AssertionError("unapproved hosts must never be fetched")

    monkeypatch.setattr("app.api.submissions.fetch_listing_content", reject_fetch)
    response = client.post(
        "/submissions",
        json={
            "title": "Used bicycle",
            "description": "Used bicycle in good condition with service history.",
            "listing_url": "https://example.com/item",
        },
        headers=headers,
    )

    assert response.status_code == 202, response.text
    db = db_session.SessionLocal()
    try:
        submission = db.query(Submission).filter(Submission.id == response.json()["id"]).one()
        assessment = submission.metadata_json["listing_url_analysis"]
        assert "url_unverified_host" in assessment["risk_factors"]
        assert "listing_import_incomplete" not in assessment["risk_factors"]
    finally:
        db.close()


def test_submission_rejects_bad_json_auth_xss_and_oversized_requests(email_sink, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    headers = _auth_headers("validation@example.com", email_sink)

    malformed = client.post("/submissions", content=b"{", headers={**headers, "Content-Type": "application/json"})
    assert malformed.status_code == 400
    unauthorized = client.post("/submissions", json={"title": "x", "description": "y"})
    assert unauthorized.status_code == 401
    xss = client.post(
        "/submissions",
        json={"title": "<img src=x onerror=alert(1)>", "description": "Listing", "contact_email": "contact@example.com"},
        headers=headers,
    )
    assert xss.status_code == 400
    oversized = client.post(
        "/submissions",
        json={"title": "Listing", "description": "Text"},
        headers={**headers, "Content-Length": str(settings.max_submission_body_bytes + 1)},
    )
    assert oversized.status_code == 413

    monkeypatch.setattr(settings, "max_submission_body_bytes", 64)
    chunked_oversized = client.post(
        "/submissions",
        content=iter([b"{" + b" " * 64, b"}"]),
        headers={**headers, "Content-Type": "application/json"},
    )
    assert chunked_oversized.status_code == 413

    missing_content = client.post(
        "/submissions",
        json={"title": "", "description": ""},
        headers=headers,
    )
    assert missing_content.status_code == 422


def test_submission_rejects_bad_images_and_enforces_resolution_size_and_count(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    headers = _auth_headers("images@example.com", email_sink)

    wrong_mime = _image_payload()
    wrong_mime["content_type"] = "text/html"
    response = client.post(
        "/submissions",
        json={"title": "Listing", "description": "Text", "contact_email": "contact@example.com", "images": [wrong_mime]},
        headers=headers,
    )
    assert response.status_code == 400

    spoofed = _image_payload()
    spoofed["filename"] = "listing.jpg"
    spoofed["content_type"] = "image/jpeg"
    response = client.post(
        "/submissions",
        json={"title": "Listing", "description": "Text", "contact_email": "contact@example.com", "images": [spoofed]},
        headers=headers,
    )
    assert response.status_code == 400

    invalid_base64 = {"filename": "invalid.png", "content_type": "image/png", "data": "not-base64!"}
    response = client.post(
        "/submissions",
        json={"title": "Listing", "description": "Text", "contact_email": "contact@example.com", "images": [invalid_base64]},
        headers=headers,
    )
    assert response.status_code == 400

    too_large = {"filename": "large.png", "content_type": "image/png",
                 "data": base64.b64encode(b"x" * (settings.max_image_size_bytes + 1)).decode("ascii")}
    response = client.post(
        "/submissions",
        json={"title": "Listing", "description": "Text", "contact_email": "contact@example.com", "images": [too_large]},
        headers=headers,
    )
    assert response.status_code == 413

    too_many = [_image_payload() for _ in range(settings.max_images_per_submission + 1)]
    response = client.post(
        "/submissions",
        json={"title": "Listing", "description": "Text", "contact_email": "contact@example.com", "images": too_many},
        headers=headers,
    )
    assert response.status_code == 400

    too_many_pixels = _image_payload(width=5001, height=5000)
    response = client.post(
        "/submissions",
        json={"title": "Listing", "description": "Text", "contact_email": "contact@example.com", "images": [too_many_pixels]},
        headers=headers,
    )
    assert response.status_code == 400


def test_submission_enforces_daily_user_quota(email_sink, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    monkeypatch.setattr(settings, "daily_submission_quota", 1)
    headers = _auth_headers("quota@example.com", email_sink)
    first = client.post("/submissions", json={"title": "First", "description": "Text", "contact_email": "contact@example.com"}, headers=headers)
    assert first.status_code == 202
    second = client.post("/submissions", json={"title": "Second", "description": "Text", "contact_email": "contact@example.com"}, headers=headers)
    assert second.status_code == 429


def test_submission_runs_plugin_chord_and_persists_aggregated_result(email_sink, monkeypatch, tmp_path):
    RATE_LIMIT_BUCKETS.clear()
    monkeypatch.setattr(settings, "daily_submission_quota", 100)
    monkeypatch.setattr(settings, "media_storage_path", str(tmp_path))
    previous_value = celery_app.conf.get("task_always_eager", False)
    celery_app.conf.task_always_eager = True
    monkeypatch.setattr("app.api.submissions.fetch_listing_content", lambda url: {
        "title": "Imported title",
        "description": "Imported description with product details.",
        "images": [],
        "final_url": "https://www.olx.ua/item/123",
        "redirect_chain": [],
    })
    webhook_calls: list[str] = []
    monkeypatch.setattr(deliver_completion_webhook, "delay", lambda submission_id: webhook_calls.append(submission_id))
    try:
        headers = _auth_headers("analysis@example.com", email_sink)
        accepted = client.post(
            "/submissions",
            json={
                "title": "Терміново продаю безкоштовно",
                "description": "Передоплата та переказ на карту сьогодні.",
                "contact_email": "analysis@example.com",
                "listing_url": "https://www.olx.ua/item/123",
                "metadata": {"source": "unknown"},
                "images": [_image_payload()],
            },
            headers=headers,
        )
        assert accepted.status_code == 202, accepted.text
        result = client.get(f"/submissions/{accepted.json()['id']}", headers=headers)
        assert result.status_code == 200
        body = result.json()
        assert body["status"] == "COMPLETED"
        assert body["verdict"] == body["analysis_results"]["aggregator"]["verdict"]
        assert body["fraud_score"] == body["analysis_results"]["aggregator"]["score"]
        assert set(body["analysis_results"]["modules"]) == {"nlp", "cv", "metadata_behavior"}
        assert body["analysis_results"]["degraded"] is False
        assert body["analysis_results"]["modules"]["nlp"]["risk_spans"]
        url_analysis = body["analysis_results"]["modules"]["nlp"]["details"]["listing_url_analysis"]
        assert url_analysis["host"] == "www.olx.ua"
        assert url_analysis["import_available"] is True
        cv_result = body["analysis_results"]["modules"]["cv"]
        cv_image_result = cv_result["details"]["images"][0]
        cv_image = cv_image_result["details"]
        if analyzer_registry.get("cv").analyzer.vision_language.available:
            consistency = cv_image["text_image_consistency"]
            assert consistency["vision_model_id"] == f"{settings.siglip2_model_id}@{settings.siglip2_model_revision}"
            assert cv_image_result["protocol_checks"]["text_image_consistency"] in {"review", "not_flagged"}
        if Path(settings.ai_image_detector_model_path).is_file():
            ai_detection = cv_image.get("ai_generated_detector", {})
            if ai_detection.get("probability", 0) >= settings.cv_ai_generated_probability_threshold:
                assert "ai_generated_regions" in cv_image
                assert all(
                    {"left", "top", "width", "height", "score_drop", "masked_probability"}.issubset(region)
                    for region in cv_image["ai_generated_regions"]
                )
        assert webhook_calls == [accepted.json()["id"]]
    finally:
        celery_app.conf.task_always_eager = previous_value


def test_failed_plugin_retries_then_uses_configured_degraded_default(email_sink, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    previous_value = celery_app.conf.get("task_always_eager", False)
    celery_app.conf.task_always_eager = True
    original_get = analyzer_registry.get
    calls = {"nlp": 0}

    class FailingNLPPlugin:
        name = "nlp"

        def analyze(self, context):
            raise RuntimeError("simulated plugin failure")

    def get_plugin(name):
        if name == "nlp":
            calls["nlp"] += 1
            return FailingNLPPlugin()
        return original_get(name)

    monkeypatch.setattr(analyzer_registry, "get", get_plugin)
    try:
        headers = _auth_headers("degraded@example.com", email_sink)
        accepted = client.post(
            "/submissions",
            json={
                "title": "Ordinary listing",
                "description": "A normal listing description for testing.",
                "contact_email": "degraded@example.com",
            },
            headers=headers,
        )
        assert accepted.status_code == 202, accepted.text
        result = client.get(f"/submissions/{accepted.json()['id']}", headers=headers)
        assert result.status_code == 200
        body = result.json()
        nlp_result = body["analysis_results"]["modules"]["nlp"]
        assert body["status"] == "COMPLETED"
        assert calls["nlp"] == settings.analysis_max_retries + 1
        assert nlp_result["score"] == settings.analysis_failure_default_score
        assert nlp_result["degraded"] is True
        assert body["analysis_results"]["degraded"] is True
    finally:
        celery_app.conf.task_always_eager = previous_value


def test_user_can_list_only_their_submissions(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    _register("first@example.com", email_sink)
    _register("second@example.com", email_sink)

    first_token = _login("first@example.com")["access_token"]
    second_token = _login("second@example.com")["access_token"]

    first_submission = client.post(
        "/submissions",
        json={"title": "First listing", "description": "Only for first user", "contact_email": "first@example.com"},
        headers={"Authorization": f"Bearer {first_token}"},
    )
    assert first_submission.status_code == 202, first_submission.text

    second_submission = client.post(
        "/submissions",
        json={"title": "Second listing", "description": "Only for second user", "contact_email": "second@example.com"},
        headers={"Authorization": f"Bearer {second_token}"},
    )
    assert second_submission.status_code == 202, second_submission.text

    first_list = client.get("/submissions", headers={"Authorization": f"Bearer {first_token}"})
    second_list = client.get("/submissions", headers={"Authorization": f"Bearer {second_token}"})

    assert first_list.status_code == 200
    assert second_list.status_code == 200
    assert len(first_list.json()) == 1
    assert len(second_list.json()) == 1
    assert first_list.json()[0]["title"] == "First listing"
    assert second_list.json()[0]["title"] == "Second listing"

def test_chord_error_callback_still_completes_the_submission(email_sink, monkeypatch):
    RATE_LIMIT_BUCKETS.clear()
    from app.workers.celery_app import finalize_failed_analysis

    monkeypatch.setattr(deliver_completion_webhook, "delay", lambda submission_id: None)
    _register("chord-error@example.com", email_sink)
    db = db_session.SessionLocal()
    try:
        user = db.query(User).filter(User.email == "chord-error@example.com").one()
        submission = Submission(
            user_id=str(user.id),
            title="Stuck listing",
            description="Analysis chord failed midway.",
            status=ProcessingStatus.ANALYZING,
        )
        db.add(submission)
        db.commit()
        submission_id = str(submission.id)
    finally:
        db.close()

    outcome = finalize_failed_analysis(None, RuntimeError("TimeLimitExceeded"), None, submission_id)

    assert outcome["status"] == ProcessingStatus.COMPLETED.value
    assert outcome["degraded"] is True
    db = db_session.SessionLocal()
    try:
        stored = db.query(Submission).filter(Submission.id == submission_id).one()
        assert stored.status is ProcessingStatus.COMPLETED
        assert stored.verdict is not None
        assert stored.analysis_results["degraded"] is True
    finally:
        db.close()

def test_url_imported_submission_excludes_submitter_behavior(email_sink):
    RATE_LIMIT_BUCKETS.clear()
    _register("checker@example.com", email_sink)
    db = db_session.SessionLocal()
    try:
        user = db.query(User).filter(User.email == "checker@example.com").one()
        listing = {"listing_url": "https://www.olx.ua/item/777"}
        first = Submission(user_id=str(user.id), title="Same ad", description="Same text", metadata_json=listing)
        second = Submission(user_id=str(user.id), title="Same ad", description="Same text", metadata_json=listing)
        db.add_all([first, second])
        db.commit()
        behavior = _analysis_context(db, str(second.id))["behavior"]
    finally:
        db.close()

    assert behavior["submitter_behavior_excluded"] is True
    assert behavior["submissions_24h"] == 1
    assert behavior["active_sessions"] == 0
    assert behavior["account_age_days"] == 10_000
    assert behavior["text_reuse_count"] == 0

def test_quota_day_starts_at_midnight_gmt_plus_2(monkeypatch):
    from app.api.submissions import quota_day_start
    from app.core.config import settings

    monkeypatch.setattr(settings, "quota_timezone_offset_hours", 2)

    # 23:30 UTC = 01:30 GMT+2, which is the previous UTC day at 22:00 UTC
    now = datetime(2026, 12, 9, 23, 30, tzinfo=timezone.utc)
    assert quota_day_start(now) == datetime(2026, 12, 9, 22, 0, tzinfo=timezone.utc)
    # 21:00 UTC = 23:00 GMT+2, which is the next midnight boundary at 22:00 UTC
    now = datetime(2026, 12, 9, 21, 0, tzinfo=timezone.utc)
    assert quota_day_start(now) == datetime(2026, 12, 8, 22, 0, tzinfo=timezone.utc)
