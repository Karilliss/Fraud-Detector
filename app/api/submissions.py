from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import os
import re
import textwrap
import unicodedata
import uuid
import warnings
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from fastapi.routing import APIRoute
from nh3 import clean as sanitize_html
from PIL import Image, UnidentifiedImageError
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

try:
    from reportlab.pdfgen import canvas  # type: ignore
except Exception:  # pragma: no cover - fallback for Python 3.9 compatibility.
    canvas = None

from app.core.enums import ModeratorDecision, ProcessingStatus, UserRole, Verdict
from app.core.config import settings
from app.core.security import get_current_user
from app.db.models import Appeal, HiddenSubmissionHistory, ModerationRecord, Submission, SubmissionMedia, User
from app.db.session import get_db
from app.workers.celery_app import analyze_submission
from app.modules.url_inspection import ListingImportError, fetch_listing_content, inspect_listing_url

class SubmissionBodyLimitRoute(APIRoute):
    def get_route_handler(self):
        original_handler = super().get_route_handler()

        async def handler(request):
            if request.method == "POST" and request.url.path == "/submissions":
                body = bytearray()
                async for chunk in request.stream():
                    if len(body) + len(chunk) > settings.max_submission_body_bytes:
                        raise HTTPException(status_code=413, detail="submission request is too large")
                    body.extend(chunk)
                request._body = bytes(body)
            return await original_handler(request)

        return handler


router = APIRouter(prefix="/submissions", tags=["submissions"], route_class=SubmissionBodyLimitRoute)


class SubmissionImageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str = Field(..., min_length=1, max_length=255)
    content_type: str = Field(..., min_length=1, max_length=100)
    data: str = Field(..., min_length=1)


class SubmissionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(default="", max_length=255)
    description: str = Field(default="", max_length=100_000)
    contact_email: EmailStr | None = None
    metadata: Optional[dict[str, Any]] = None
    images: list[SubmissionImageInput] = Field(default_factory=list)
    listing_url: str | None = Field(default=None, max_length=2048)


class SubmissionModerationRequest(BaseModel):
    decision: ModeratorDecision
    reason: str = Field(default="Manual review")


class SubmissionResponse(BaseModel):
    id: str
    title: str
    status: str
    created_at: Optional[str] = None
    verdict: Optional[str] = None
    fraud_score: Optional[float] = None
    result_summary: Optional[str] = None
    analysis_results: Optional[dict[str, Any]] = None


@dataclass(frozen=True)
class ValidatedImage:
    storage_key: str
    content_type: str
    sha256: str
    data: bytes
    width: int
    height: int


def quota_day_start(now: datetime | None = None) -> datetime:
    """Початок квотної доби у поясі з конфігурації (за замовчуванням GMT+2), в UTC."""
    quota_tz = timezone(timedelta(hours=settings.quota_timezone_offset_hours))
    local_now = (now or datetime.now(timezone.utc)).astimezone(quota_tz)
    return local_now.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)


def _validate_plain_text(value: str, field_name: str) -> None:
    sanitized = sanitize_html(value, tags=set(), attributes={})
    if html.unescape(sanitized) != value or re.search(r"(?i)\b(?:javascript|vbscript)\s*:", value):
        raise HTTPException(status_code=400, detail=f"{field_name} must contain plain text, not HTML or script URLs")


def _validate_json_strings(value: Any, path: str = "metadata") -> None:
    if isinstance(value, str):
        _validate_plain_text(value, path)
    elif isinstance(value, dict):
        for key, item in value.items():
            _validate_json_strings(key, path)
            _validate_json_strings(item, path)
    elif isinstance(value, list):
        for item in value:
            _validate_json_strings(item, path)


def _validate_images(images: list[SubmissionImageInput]) -> list[ValidatedImage]:
    if len(images) > settings.max_images_per_submission:
        raise HTTPException(status_code=400, detail=f"at most {settings.max_images_per_submission} images are allowed")

    allowed = {
        "image/jpeg": ("JPEG", {".jpg", ".jpeg"}, "jpg"),
        "image/png": ("PNG", {".png"}, "png"),
    }
    validated: list[ValidatedImage] = []
    for image in images:
        content_type = image.content_type.lower().strip()
        expected = allowed.get(content_type)
        extension = Path(image.filename.replace("\\", "/")).suffix.lower()
        if expected is None or extension not in expected[1]:
            raise HTTPException(status_code=400, detail="image filename and MIME type must be JPEG or PNG")
        try:
            data = base64.b64decode(image.data, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="image data must be valid base64") from exc
        if len(data) > settings.max_image_size_bytes:
            raise HTTPException(status_code=413, detail="image exceeds the maximum allowed size")
        if not data:
            raise HTTPException(status_code=400, detail="image must not be empty")

        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(BytesIO(data)) as decoded_image:
                    image_format = decoded_image.format
                    width, height = decoded_image.size
                    if image_format != expected[0]:
                        raise HTTPException(status_code=400, detail="image content does not match its MIME type")
                    if width * height > settings.max_image_pixels:
                        raise HTTPException(status_code=400, detail="image resolution exceeds the maximum allowed pixels")
                    decoded_image.verify()
                with Image.open(BytesIO(data)) as decoded_image:
                    decoded_image.load()
        except HTTPException:
            raise
        except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
            raise HTTPException(status_code=400, detail="image is invalid or cannot be decoded") from exc

        suffix = expected[2]
        validated.append(
            ValidatedImage(
                storage_key=f"{uuid.uuid4().hex}.{suffix}",
                content_type=content_type,
                sha256=hashlib.sha256(data).hexdigest(),
                data=data,
                width=width,
                height=height,
            )
        )
    return validated


def _write_media_file(image: ValidatedImage) -> Path:
    root = Path(settings.media_storage_path)
    root.mkdir(parents=True, exist_ok=True)
    destination = root / image.storage_key
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as target:
        target.write(image.data)
    return destination


def _remove_media_files(paths: list[Path]) -> None:
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def _submission_score(submission: Submission) -> float:
    if submission.fraud_score is not None:
        return float(submission.fraud_score)
    metadata = submission.metadata_json or {}
    if isinstance(metadata, dict):
        value = metadata.get("fraud_score")
        if isinstance(value, (int, float)):
            return float(value)
    return 0.0


def _ascii_safe(value: str) -> str:
    return unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")


def _pdf_escape(value: str) -> str:
    return _ascii_safe(value).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _register_unicode_pdf_fonts() -> tuple[str, str]:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    font_dir = Path("/usr/share/fonts/truetype/dejavu")
    regular_path = font_dir / "DejaVuSans.ttf"
    bold_path = font_dir / "DejaVuSans-Bold.ttf"
    if not regular_path.is_file() or not bold_path.is_file():
        raise RuntimeError("Unicode PDF fonts are unavailable")

    regular_name = "FraudDetectorUnicode"
    bold_name = "FraudDetectorUnicode-Bold"
    registered_fonts = set(pdfmetrics.getRegisteredFontNames())
    if regular_name not in registered_fonts:
        pdfmetrics.registerFont(TTFont(regular_name, str(regular_path)))
    if bold_name not in registered_fonts:
        pdfmetrics.registerFont(TTFont(bold_name, str(bold_path)))
    return regular_name, bold_name


def _scoring_risk_factors(module_name: str, module_result: dict[str, Any], analysis_results: dict[str, Any]) -> list[str]:
    informational = {
        "duplicate_media", "reused_photo", "submission_burst", "elevated_submission_rate",
        "new_account_activity_burst", "high_daily_activity", "rapid_repeat_submission",
        "analysis_module_unavailable",
    }
    aggregate = analysis_results.get("aggregator") or {}
    weights = aggregate.get("weights") or {}
    images = module_result.get("details", {}).get("images", [])
    detectors = [
        image.get("details", {}).get("ai_generated_detector")
        for image in images if isinstance(image, dict)
    ]
    detectors = [detector for detector in detectors if isinstance(detector, dict)]
    factors = []
    for factor in module_result.get("risk_factors", []):
        if not isinstance(factor, str) or factor in informational:
            continue
        if factor == "ai_generation_detector_signal" and detectors and all(detector.get("score_weight") == 0 for detector in detectors):
            continue
        if weights.get(module_name) == 0 or module_result.get("score") == 0:
            score = aggregate.get("score")
            weighted_score = aggregate.get("weighted_score")
            if not (factor == "text_image_mismatch_signal" and isinstance(score, (int, float)) and isinstance(weighted_score, (int, float)) and score > weighted_score):
                continue
        factors.append(factor)
    return factors


def _build_pdf_bytes(
    title: str,
    submission: Submission,
    history: list[ModerationRecord],
    lang: Literal["uk", "en"] = "uk",
) -> bytes:
    english = lang == "en"
    labels = {
        "report": "Fraud Detector - report" if english else "Звіт Fraud Detector",
        "submission": "Submission" if english else "Подання",
        "description": "Listing text" if english else "Текст оголошення",
        "status": "Status" if english else "Статус",
        "verdict": "Verdict" if english else "Вердикт",
        "score": "FraudScore",
        "summary": "Summary" if english else "Підсумок",
        "history": "Moderation history" if english else "Історія модерації",
        "module": "Module" if english else "Модуль",
        "fallback": "degraded fallback used" if english else "використано резервний результат через збій",
        "risk": "Risk factor" if english else "Фактор ризику",
        "decision": "Moderator decision" if english else "Рішення модератора",
        "human_verdict": "human verdict" if english else "вердикт модератора",
        "summary_text": "Automated analysis completed" if english else "Автоматичний аналіз завершено",
        "degraded_text": "Some modules used fallback results" if english else "Частина модулів використала резервні оцінки",
    }
    summary = (
        f"{labels['summary_text']}. FraudScore: {_submission_score(submission):.4f}; "
        f"verdict: {submission.verdict.value if submission.verdict else 'N/A'}."
    )
    if isinstance(submission.analysis_results, dict) and submission.analysis_results.get("degraded"):
        summary += f" {labels['degraded_text']}."
    lines = [
        labels["report"],
        f"{labels['submission']}: {submission.title}",
        f"{labels['description']}:",
        *(line for paragraph in (getattr(submission, "description", "") or "—").splitlines() for line in (textwrap.wrap(paragraph, width=100, break_long_words=True, break_on_hyphens=False) or [""])),
        f"{labels['status']}: {submission.status.value}",
        f"{labels['verdict']}: {submission.verdict.value if submission.verdict else 'N/A'}",
        f"{labels['score']}: {_submission_score(submission):.2f}",
        f"{labels['summary']}: {summary}",
        f"{labels['history']}:",
    ]
    analysis_results = submission.analysis_results or {}
    module_results = analysis_results.get("modules", {}) if isinstance(analysis_results, dict) else {}
    for module_name, module_result in sorted(module_results.items()):
        if not isinstance(module_result, dict):
            continue
        lines.append(f"{labels['module']} {module_name}: score {module_result.get('score', 0):.4f}")
        if module_result.get("degraded"):
            lines.append(f"{labels['module']} {module_name}: {labels['fallback']}")
        for factor in _scoring_risk_factors(module_name, module_result, analysis_results):
            lines.append(f"{labels['risk']} ({module_name}): {factor}")
    for item in history:
        lines.append(
            f"- {labels['decision']} {item.decision.value}; {labels['human_verdict']} "
            f"{item.final_verdict.value if item.final_verdict else 'N/A'}: {item.reason[:80]}"
        )
    if canvas is not None:
        regular_font, bold_font = _register_unicode_pdf_fonts()
        buffer = BytesIO()
        pdf = canvas.Canvas(buffer)
        pdf.setTitle(f"Fraud report: {title}")
        pdf.setFont(bold_font, 18)
        pdf.drawString(60, 780, labels["report"])
        pdf.setFont(regular_font, 12)
        y = 750
        for line in lines:
            pdf.drawString(60, y, line[:110])
            y -= 18
            if y < 80:
                pdf.showPage()
                y = 760
        pdf.showPage()
        pdf.save()
        return buffer.getvalue()

    text_lines = [
        f"BT /F1 14 Tf 50 760 Td ({_pdf_escape(title)}) Tj ET",
    ]
    y = 725
    for idx, line in enumerate(lines):
        text_lines.append(f"BT /F1 11 Tf 50 {y} Td ({_pdf_escape(line)}) Tj ET")
        y -= 18
    stream_content = "\n".join(text_lines).encode("latin-1")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream_content), stream_content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f"{idx} 0 obj\n{obj.decode('latin-1')}\nendobj\n".encode("latin-1"))
    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("latin-1"))
    pdf.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("latin-1"))
    return bytes(pdf)


@router.post("", status_code=status.HTTP_202_ACCEPTED)
def create_submission(
    payload: SubmissionCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    title = payload.title.strip()
    description = payload.description.strip()
    metadata = dict(payload.metadata or {})
    image_inputs = list(payload.images)
    marketplace_author_hash = None
    if payload.listing_url:
        try:
            url_assessment = inspect_listing_url(payload.listing_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="listing URL is invalid") from exc
        imported_listing = None
        if url_assessment["fetch_supported"]:
            try:
                imported_listing = fetch_listing_content(payload.listing_url)
            except ListingImportError as exc:
                url_assessment["risk_factors"].append("listing_import_failed")
                if exc.risk_factor:
                    url_assessment["risk_factors"].append(exc.risk_factor)
                if exc.critical:
                    url_assessment["critical"] = True
                url_assessment["score"] = min(1.0, round(url_assessment["score"] + 0.15, 4))
        if imported_listing:
            title = title or imported_listing["title"]
            description = description or imported_listing["description"]
            marketplace_author_hash = imported_listing.get("marketplace_author_hash")
            url_assessment["final_url"] = imported_listing["final_url"]
            url_assessment["redirect_chain"] = imported_listing["redirect_chain"]
            imported_images = [SubmissionImageInput(**image) for image in imported_listing["images"]]
            image_inputs = [*image_inputs, *imported_images][:settings.max_images_per_submission]
            url_assessment["imported_fields"] = [
                name for name, value in (
                    ("title", imported_listing["title"]),
                    ("description", imported_listing["description"]),
                    ("images", imported_listing["images"]),
                ) if value
            ]
        url_assessment["import_available"] = bool(
            imported_listing
            and (imported_listing["title"] or imported_listing["description"] or imported_listing["images"])
        )
        if not title or not description:
            url_assessment["risk_factors"].append("listing_import_incomplete")
            url_assessment["score"] = max(float(url_assessment["score"]), 0.65)
            title = title or "Оголошення за посиланням"
            description = description or "Вміст сторінки не отримано; перевірено лише URL."
        metadata["listing_url"] = url_assessment["safe_url"]
        metadata["listing_url_analysis"] = url_assessment

    if not title or not description:
        raise HTTPException(status_code=422, detail="title and description are required, or import a supported listing URL")
    _validate_plain_text(title, "title")
    _validate_plain_text(description, "description")
    if payload.contact_email:
        _validate_plain_text(payload.contact_email, "contact_email")
    _validate_json_strings(metadata)
    validated_images = _validate_images(image_inputs)

    user = db.query(User).filter(User.id == str(current_user.id)).with_for_update().first()
    if user is None or not user.is_active or not user.is_verified:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required")
    today = quota_day_start()
    used_quota = db.query(func.count(Submission.id)).filter(
        Submission.user_id == str(user.id), Submission.created_at >= today
    ).scalar() or 0
    if used_quota >= settings.daily_submission_quota:
        raise HTTPException(status_code=429, detail="daily submission quota exceeded")

    submission = Submission(
        user_id=str(user.id),
        marketplace_author_hash=marketplace_author_hash,
        title=title,
        description=description,
        contact_email=payload.contact_email,
        metadata_json=metadata or None,
        status=ProcessingStatus.PENDING,
        verdict=None,
        result_summary=None,
    )
    saved_files: list[Path] = []
    try:
        db.add(submission)
        db.flush()
        for image in validated_images:
            saved_files.append(_write_media_file(image))
            db.add(
                SubmissionMedia(
                    submission_id=str(submission.id),
                    storage_key=image.storage_key,
                    content_type=image.content_type,
                    sha256=image.sha256,
                    size_bytes=len(image.data),
                    width=image.width,
                    height=image.height,
                )
            )
        db.commit()
        db.refresh(submission)
    except OSError as exc:
        db.rollback()
        _remove_media_files(saved_files)
        raise HTTPException(status_code=503, detail="media storage unavailable") from exc
    except Exception:
        db.rollback()
        _remove_media_files(saved_files)
        raise

    try:
        analyze_submission.delay(str(submission.id))
    except Exception as exc:
        db.delete(submission)
        db.commit()
        _remove_media_files(saved_files)
        raise HTTPException(status_code=503, detail="analysis queue unavailable") from exc
    return {
        "id": str(submission.id),
        "status": submission.status.value,
        "message": "submission accepted to processing queue",
    }


@router.get("/{submission_id}")
def get_submission(
    submission_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SubmissionResponse:
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="submission not found")
    if submission.user_id and submission.user_id != str(current_user.id) and current_user.role.value == "USER":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="access denied")

    return SubmissionResponse(
        id=str(submission.id),
        title=submission.title,
        status=submission.status.value,
        created_at=submission.created_at.isoformat() if submission.created_at else None,
        verdict=submission.verdict.value if submission.verdict else None,
        fraud_score=submission.fraud_score,
        result_summary=submission.result_summary,
        analysis_results=submission.analysis_results,
    )


@router.get("/{submission_id}/media")
def list_submission_media(
    submission_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if submission is None:
        raise HTTPException(status_code=404, detail="submission not found")
    if submission.user_id and submission.user_id != str(current_user.id) and current_user.role == UserRole.USER:
        raise HTTPException(status_code=403, detail="access denied")
    media_rows = db.query(SubmissionMedia).filter(SubmissionMedia.submission_id == submission_id).order_by(SubmissionMedia.created_at.asc()).all()
    return [
        {
            "id": str(media.id),
            "content_type": media.content_type,
            "width": media.width,
            "height": media.height,
            "url": f"/submissions/{submission_id}/media/{media.id}",
        }
        for media in media_rows
    ]


@router.get("/{submission_id}/media/{media_id}")
def get_submission_media(
    submission_id: str,
    media_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if submission is None:
        raise HTTPException(status_code=404, detail="submission not found")
    if submission.user_id and submission.user_id != str(current_user.id) and current_user.role == UserRole.USER:
        raise HTTPException(status_code=403, detail="access denied")
    media = db.query(SubmissionMedia).filter(
        SubmissionMedia.id == media_id,
        SubmissionMedia.submission_id == submission_id,
    ).first()
    if media is None:
        raise HTTPException(status_code=404, detail="media not found")
    storage_root = Path(settings.media_storage_path).resolve()
    media_path = (storage_root / media.storage_key).resolve()
    if not media_path.is_relative_to(storage_root) or not media_path.is_file():
        raise HTTPException(status_code=404, detail="media not found")
    if media.content_type not in {"image/jpeg", "image/png"}:
        raise HTTPException(status_code=415, detail="unsupported media type")
    return Response(
        content=media_path.read_bytes(),
        media_type=media.content_type,
        headers={"Content-Disposition": "inline", "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"},
    )


@router.get("")
def list_submissions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[SubmissionResponse]:
    user_id = str(current_user.id)
    hidden_ids = select(HiddenSubmissionHistory.submission_id).where(
        HiddenSubmissionHistory.user_id == user_id
    )
    query = db.query(Submission)
    if current_user.role.value == "USER":
        query = query.filter(Submission.user_id == user_id)
    submissions = query.filter(~Submission.id.in_(hidden_ids)).order_by(
        Submission.created_at.desc(), Submission.id.desc()
    ).all()

    return [
        SubmissionResponse(
            id=str(item.id),
            title=item.title,
            status=item.status.value,
            created_at=item.created_at.isoformat() if item.created_at else None,
            verdict=item.verdict.value if item.verdict else None,
            fraud_score=item.fraud_score,
            result_summary=item.result_summary,
            analysis_results=item.analysis_results,
        )
        for item in submissions
    ]


@router.delete("/history/clear")
def clear_submission_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    user_id = str(current_user.id)
    hidden_ids = select(HiddenSubmissionHistory.submission_id).where(HiddenSubmissionHistory.user_id == user_id)
    query = db.query(Submission.id)
    if current_user.role == UserRole.USER:
        query = query.filter(Submission.user_id == user_id)
    submission_ids = [row[0] for row in query.filter(~Submission.id.in_(hidden_ids)).all()]
    db.add_all(
        HiddenSubmissionHistory(user_id=user_id, submission_id=submission_id)
        for submission_id in submission_ids
    )
    if submission_ids:
        db.commit()
    return {"hidden_count": len(submission_ids)}


@router.post("/{submission_id}/moderate")
def moderate_submission(
    submission_id: str,
    payload: SubmissionModerationRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if current_user.role not in {UserRole.ADMIN, UserRole.MODERATOR}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="moderator access required")

    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="submission not found")
    if submission.status != ProcessingStatus.COMPLETED:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="submission must be completed before moderation")
    if db.query(ModerationRecord).filter(ModerationRecord.submission_id == submission_id).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="submission has already been reviewed")

    final_verdict = Verdict.SAFE if payload.decision == ModeratorDecision.APPROVED else Verdict.DANGEROUS
    now = datetime.now(timezone.utc)
    appeal = db.query(Appeal).filter(Appeal.submission_id == submission_id, Appeal.resolved_at.is_(None)).first()
    if appeal is None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="submission is not in the moderation queue")
    appeal.moderator_id = str(current_user.id)
    appeal.decision = payload.decision
    appeal.final_verdict = final_verdict
    appeal.resolved_at = now

    record = ModerationRecord(
        submission_id=str(submission.id),
        moderator_id=str(current_user.id),
        decision=payload.decision,
        reason=payload.reason,
        final_verdict=final_verdict,
        fraud_score=_submission_score(submission),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "submission_id": str(submission.id),
        "moderator_id": str(current_user.id),
        "decision": record.decision.value,
        "final_verdict": record.final_verdict.value if record.final_verdict else None,
        "automated_verdict": submission.verdict.value if submission.verdict else None,
        "reason": record.reason,
    }


@router.get("/{submission_id}/history")
def get_submission_history(
    submission_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="submission not found")
    if submission.user_id and submission.user_id != str(current_user.id) and current_user.role.value == "USER":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="access denied")

    events = db.query(ModerationRecord).filter(ModerationRecord.submission_id == submission_id).order_by(ModerationRecord.created_at.asc()).all()
    appeal = db.query(Appeal).filter(Appeal.submission_id == submission_id).first()
    history = [
        {
            "event_type": "MODERATION_DECISION",
            "id": str(event.id),
            "submission_id": str(event.submission_id),
            "moderator_id": str(event.moderator_id),
            "decision": event.decision.value,
            "reason": event.reason,
            "final_verdict": event.final_verdict.value if event.final_verdict else None,
            "fraud_score": event.fraud_score,
            "created_at": event.created_at.isoformat() if event.created_at else None,
        }
        for event in events
    ]
    if appeal is not None:
        history.append({
            "event_type": "APPEAL",
            "id": str(appeal.id),
            "submission_id": str(appeal.submission_id),
            "reason": appeal.reason,
            "moderator_question": appeal.moderator_question,
            "user_response": appeal.user_response,
            "decision": appeal.decision.value if appeal.decision else None,
            "final_verdict": appeal.final_verdict.value if appeal.final_verdict else None,
            "created_at": appeal.created_at.isoformat() if appeal.created_at else None,
            "resolved_at": appeal.resolved_at.isoformat() if appeal.resolved_at else None,
        })
    return sorted(history, key=lambda event: event.get("created_at") or "")


@router.get("/{submission_id}/report")
def get_submission_report(
    submission_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="submission not found")
    if submission.user_id and submission.user_id != str(current_user.id) and current_user.role.value == "USER":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="access denied")
    if submission.status != ProcessingStatus.COMPLETED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="report is not ready")

    history = db.query(ModerationRecord).filter(ModerationRecord.submission_id == submission_id).order_by(ModerationRecord.created_at.asc()).all()
    appeal = db.query(Appeal).filter(Appeal.submission_id == submission_id).first()
    last_moderation = history[-1] if history else None
    return {
        "submission_id": str(submission.id),
        "title": submission.title,
        "description": submission.description,
        "created_at": submission.created_at.isoformat() if submission.created_at else None,
        "status": submission.status.value,
        "verdict": submission.verdict.value if submission.verdict else None,
        "fraud_score": submission.fraud_score,
        "result_summary": submission.result_summary,
        "analysis_results": submission.analysis_results,
        "appeal": {
            "id": appeal.id,
            "reason": appeal.reason,
            "moderator_question": appeal.moderator_question,
            "user_response": appeal.user_response,
            "decision": appeal.decision.value if appeal.decision else None,
            "final_verdict": appeal.final_verdict.value if appeal.final_verdict else None,
            "resolved_at": appeal.resolved_at.isoformat() if appeal.resolved_at else None,
        } if appeal else None,
        "moderator_decision": {
            "decision": last_moderation.decision.value,
            "final_verdict": last_moderation.final_verdict.value if last_moderation.final_verdict else None,
            "reason": last_moderation.reason,
            "created_at": last_moderation.created_at.isoformat() if last_moderation.created_at else None,
        } if last_moderation else None,
        "history": [
            {
                "decision": item.decision.value,
                "reason": item.reason,
                "final_verdict": item.final_verdict.value if item.final_verdict else None,
                "fraud_score": item.fraud_score,
            }
            for item in history
        ],
    }


@router.get("/{submission_id}/report.pdf")
def get_submission_report_pdf(
    submission_id: str,
    lang: Literal["uk", "en"] = "uk",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    submission = db.query(Submission).filter(Submission.id == submission_id).first()
    if not submission:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="submission not found")
    if submission.user_id and submission.user_id != str(current_user.id) and current_user.role.value == "USER":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="access denied")
    if submission.status != ProcessingStatus.COMPLETED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="report is not ready")

    history = db.query(ModerationRecord).filter(ModerationRecord.submission_id == submission_id).order_by(ModerationRecord.created_at.asc()).all()
    pdf_bytes = _build_pdf_bytes(submission.title, submission, history, lang=lang)

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="fraud_report_{submission_id}.pdf"'},
    )


class AppealCreateRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=5000)


class AppealResponseRequest(BaseModel):
    response: str = Field(..., min_length=1, max_length=5000)


@router.post("/{submission_id}/appeals", status_code=status.HTTP_201_CREATED)
def create_appeal(
    submission_id: str,
    payload: AppealCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _validate_plain_text(payload.reason, "appeal reason")
    submission = db.query(Submission).filter(Submission.id == submission_id).with_for_update().first()
    if submission is None:
        raise HTTPException(status_code=404, detail="submission not found")
    if submission.user_id != str(current_user.id):
        raise HTTPException(status_code=403, detail="access denied")
    if submission.status != ProcessingStatus.COMPLETED:
        raise HTTPException(status_code=409, detail="only completed submissions can be appealed")
    if db.query(Appeal).filter(Appeal.submission_id == submission_id).first():
        raise HTTPException(status_code=409, detail="an appeal has already been submitted for this submission")
    appeal = Appeal(submission_id=submission_id, user_id=str(current_user.id), reason=payload.reason)
    db.add(appeal)
    db.commit()
    db.refresh(appeal)
    return {"id": appeal.id, "submission_id": submission_id, "reason": appeal.reason, "resolved": False}


@router.post("/{submission_id}/appeal-response")
def respond_to_appeal_request(
    submission_id: str,
    payload: AppealResponseRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    _validate_plain_text(payload.response, "appeal response")
    appeal = db.query(Appeal).filter(
        Appeal.submission_id == submission_id, Appeal.user_id == str(current_user.id)
    ).with_for_update().first()
    if appeal is None:
        raise HTTPException(status_code=404, detail="appeal not found")
    if appeal.resolved_at is not None:
        raise HTTPException(status_code=409, detail="appeal is already resolved")
    if appeal.requested_info_at is None or appeal.responded_at is not None:
        raise HTTPException(status_code=409, detail="moderator has not requested additional information")
    appeal.user_response = payload.response
    appeal.responded_at = datetime.now(timezone.utc)
    db.commit()
    return {"message": "additional information submitted"}
