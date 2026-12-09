from __future__ import annotations

import os
import re
import math
import time
from concurrent.futures import Future, ThreadPoolExecutor
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from typing import Any, Optional

import cv2
import imagehash
import numpy as np
import pytesseract
from PIL import ExifTags, Image, ImageChops, ImageDraw, ImageOps, UnidentifiedImageError

from app.core.config import settings
from app.modules.cv.vision_language import Siglip2ImageTextMatcher, _cpu_session_options

CONTACT_PATTERN = re.compile(
    r"(?i)(?:[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|\+?\d[\d\s().-]{7,}\d|t\.me/[a-z0-9_]{3,}|@[a-z0-9_]{3,})"
)
EDITING_SOFTWARE_PATTERN = re.compile(r"(?i)(photoshop|gimp|canva|pixlr|paint\.net|snapseed|ai[- ]generated)")
PHOTOSHOP_GIMP_PATTERN = re.compile(r"(?i)(photoshop|gimp)")
CARD_NUMBER_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
PAYMENT_LINK_PATTERN = re.compile(
    r"(?i)(?:(?:https?://|www\.)[^\s<>]*(?:pay|payment|checkout|invoice|оплат|платіж|переказ)[^\s<>]*|"
    r"(?:оплат\w*|платіж\w*|переказ\w*).{0,32}(?:https?://|www\.)[^\s<>]+)"
)
PAYMENT_SOLICITATION_PATTERN = re.compile(
    r"(?i)\b(?:prepay\s+now|pay\s+now|send\s+(?:the\s+)?payment|передоплат\w*\s+зараз|оплат\w*\s+зараз|переказ\w*\s+зараз)\b"
)
STOCK_WATERMARK_PATTERN = re.compile(r"(?i)\b(?:shutterstock|istock|getty\s+images|adobe\s+stock|alamy|dreamstime)\b")


def _is_luhn_card_number(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, character in enumerate(digits):
        digit = int(character)
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _payment_details_in_text(text: str) -> dict[str, bool]:
    return {
        "card_number": any(_is_luhn_card_number(match.group(0)) for match in CARD_NUMBER_PATTERN.finditer(text)),
        "payment_link": PAYMENT_LINK_PATTERN.search(text) is not None,
    }


def _redact_card_numbers(text: str) -> str:
    def redact(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        return f"**** **** **** {digits[-4:]}"

    return CARD_NUMBER_PATTERN.sub(redact, text)


def _ocr_contacts_and_regions(ocr_data: dict[str, Any]) -> tuple[str, list[str], list[dict[str, Any]]]:
    words = ocr_data.get("text", [])
    text = " ".join(str(word).strip() for word in words if str(word).strip())
    grouped: dict[tuple[Any, ...], list[int]] = {}
    for index, word in enumerate(words):
        if not str(word).strip():
            continue
        key = tuple(ocr_data.get(name, [0] * len(words))[index] for name in ("page_num", "block_num", "par_num", "line_num"))
        grouped.setdefault(key, []).append(index)

    contacts: set[str] = set()
    regions: list[dict[str, Any]] = []
    for indices in grouped.values():
        line_text = " ".join(str(words[index]).strip() for index in indices)
        line_contacts = CONTACT_PATTERN.findall(line_text)
        payment_details = _payment_details_in_text(line_text)
        payment_solicitation = PAYMENT_SOLICITATION_PATTERN.search(line_text) is not None
        stock_watermark = STOCK_WATERMARK_PATTERN.search(line_text) is not None
        if payment_details["card_number"]:
            line_contacts = [contact for contact in line_contacts if not _is_luhn_card_number(contact)]
        if not line_contacts and not any(payment_details.values()) and not payment_solicitation and not stock_watermark:
            continue
        contacts.update(line_contacts)
        left_values = [int(ocr_data.get("left", [0] * len(words))[index]) for index in indices]
        top_values = [int(ocr_data.get("top", [0] * len(words))[index]) for index in indices]
        right_values = [left_values[pos] + int(ocr_data.get("width", [0] * len(words))[index]) for pos, index in enumerate(indices)]
        bottom_values = [top_values[pos] + int(ocr_data.get("height", [0] * len(words))[index]) for pos, index in enumerate(indices)]
        left, top = min(left_values), min(top_values)
        regions.append({
            "left": left,
            "top": top,
            "width": max(right_values) - left,
            "height": max(bottom_values) - top,
            "text": " ".join(sorted(set(line_contacts))) if line_contacts else "Image risk text detected",
            "kind": (
                "ocr_payment_details" if any(payment_details.values()) else
                "payment_solicitation" if payment_solicitation else
                "stock_watermark" if stock_watermark else "ocr_contact"
            ),
        })
    return text, sorted(contacts), regions


@lru_cache(maxsize=4)
def _load_ai_detector(model_path: str) -> tuple[Any | None, str | None, str | None]:
    try:
        import onnxruntime

        session = onnxruntime.InferenceSession(model_path, sess_options=_cpu_session_options(), providers=["CPUExecutionProvider"])
        input_name = session.get_inputs()[0].name
        return session, input_name, None
    except Exception as exc:
        return None, None, type(exc).__name__


class CVAnalyzer:
    """Image hash, OCR, EXIF, and optional AI-image detector analysis."""

    def __init__(
        self,
        known_hashes: Optional[list[str]] = None,
        ocr_language: str | None = None,
        ai_detector_session: Any | None = None,
        vision_language_session: Any | None = None,
        vision_language_tokenizer: Any | None = None,
    ):
        self.known_hashes = tuple(known_hashes or ())
        self.ocr_language = ocr_language or settings.ocr_language
        self.ai_detector_session = ai_detector_session
        self.ai_detector_input_name: str | None = None
        self.ai_detector_error: str | None = None
        self.vision_language = Siglip2ImageTextMatcher(
            session=vision_language_session,
            tokenizer=vision_language_tokenizer,
        )
        if self.ai_detector_session is None and Path(settings.ai_image_detector_model_path).is_file():
            self.ai_detector_session, self.ai_detector_input_name, self.ai_detector_error = _load_ai_detector(
                settings.ai_image_detector_model_path
            )
        if self.ai_detector_session is not None:
            try:
                self.ai_detector_input_name = self.ai_detector_input_name or self.ai_detector_session.get_inputs()[0].name
            except Exception as exc:
                self.ai_detector_session = None
                self.ai_detector_error = type(exc).__name__

    def _predict_ai_generated_probability(self, image: Image.Image) -> dict[str, Any]:
        if self.ai_detector_session is None or self.ai_detector_input_name is None:
            raise RuntimeError("AI image detector is not loaded")
        resized = image.resize((224, 224), Image.Resampling.BICUBIC)
        pixels = np.asarray(resized, dtype=np.float32) / 255.0
        mean = np.asarray((0.485, 0.456, 0.406), dtype=np.float32)
        standard_deviation = np.asarray((0.229, 0.224, 0.225), dtype=np.float32)
        pixels = ((pixels - mean) / standard_deviation).transpose(2, 0, 1)[None, ...]
        logits = np.asarray(
            self.ai_detector_session.run(None, {self.ai_detector_input_name: pixels})[0],
            dtype=np.float64,
        ).reshape(-1)
        if logits.size != 2 or not np.isfinite(logits).all():
            raise ValueError("AI image detector returned invalid logits")
        probabilities = np.exp(logits - np.max(logits))
        probabilities /= probabilities.sum()
        return {
            "ai_generated_probability": float(probabilities[0]),
            "ai_detector_id": f"{settings.ai_image_detector_model_id}@{settings.ai_image_detector_revision}",
        }

    def _locate_ai_sensitive_regions(
        self, image: Image.Image, full_probability: float, deadline: float | None = None
    ) -> list[dict[str, Any]]:
        if full_probability < settings.cv_ai_generated_probability_threshold or self.ai_detector_session is None:
            return []
        width, height = image.size
        regions = []
        for row in range(2):
            for column in range(2):
                if deadline is not None and time.monotonic() >= deadline:
                    return sorted(regions, key=lambda region: region["score_drop"], reverse=True)
                left, top = column * width // 2, row * height // 2
                right, bottom = (column + 1) * width // 2, (row + 1) * height // 2
                masked = image.copy()
                ImageDraw.Draw(masked).rectangle((left, top, right, bottom), fill=(127, 127, 127))
                masked_probability = self._predict_ai_generated_probability(masked)["ai_generated_probability"]
                score_drop = full_probability - masked_probability
                if score_drop >= settings.cv_ai_region_score_drop_threshold:
                    regions.append({
                        "left": left,
                        "top": top,
                        "width": right - left,
                        "height": bottom - top,
                        "score_drop": round(score_drop, 4),
                        "masked_probability": round(masked_probability, 4),
                    })
        return sorted(regions, key=lambda region: region["score_drop"], reverse=True)

    @staticmethod
    def _image_source(item: Any) -> tuple[Any, dict[str, Any]]:
        if isinstance(item, dict):
            path = item.get("path") or item.get("storage_path")
            if path:
                return path, item
            return None, item
        return item, {}

    def _ocr_source(self, source: Any) -> dict[str, Any]:
        image_source = BytesIO(source) if isinstance(source, bytes) else source
        with Image.open(image_source) as opened:
            image = ImageOps.exif_transpose(opened).convert("RGB")
            return pytesseract.image_to_data(
                image, lang=self.ocr_language, output_type=pytesseract.Output.DICT, timeout=4
            )

    def _inspect_image(
        self,
        source: Any,
        metadata: dict[str, Any],
        prior_hashes: list[str],
        known_hashes: tuple[str, ...],
        trusted_analysis: Optional[dict[str, Any]] = None,
        listing_text: str = "",
        listing_title: str = "",
        rule_config: Optional[dict[str, Any]] = None,
        ocr_future: Future | None = None,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        rule_config = rule_config or {}
        image_result: dict[str, Any] = {
            "risk_factors": [],
            "details": {"media_id": str(metadata["id"])} if metadata.get("id") else {},
            "score": 0.0,
            "phash": None,
            "ocr_text": "",
            "protocol_checks": {
                "known_fraud_photo": "not_checked" if known_hashes else "not_available",
                "within_submission_duplicate": "not_checked",
                "prior_upload_exact_sha256": "not_checked",
                "reverse_image_search": "not_available",
                "ai_generated_detector": "not_available" if self.ai_detector_session is None else "not_checked",
                "text_image_consistency": "not_available",
                "ocr_contact": "not_detected",
                "editing_software_metadata": "not_detected",
            },
        }
        if metadata.get("duplicate"):
            image_result["risk_factors"].append("duplicate_media")
            duplicate_kind = metadata.get("duplicate_kind")
            check_name = "prior_upload_exact_sha256" if duplicate_kind == "prior_submission_exact_sha256" else "within_submission_duplicate"
            image_result["protocol_checks"][check_name] = "informational"
        elif "duplicate" in metadata:
            image_result["protocol_checks"]["prior_upload_exact_sha256"] = "no_match"

        size_bytes = metadata.get("size_bytes")
        if isinstance(source, (str, os.PathLike)):
            try:
                size_bytes = Path(source).stat().st_size
            except OSError:
                image_result["score"] += 0.1
                image_result["risk_factors"].append("missing_media")
                return image_result
        elif isinstance(source, bytes):
            size_bytes = len(source)
        if isinstance(size_bytes, int) and size_bytes > settings.max_image_size_bytes:
            image_result["score"] += 0.2
            image_result["risk_factors"].append("oversized_media")

        if source is None:
            width = metadata.get("width")
            height = metadata.get("height")
            if width and height and (width < 300 or height < 300):
                image_result["score"] += 0.12
                image_result["risk_factors"].append("low_resolution")
            return image_result

        try:
            image_source = BytesIO(source) if isinstance(source, bytes) else source
            with Image.open(image_source) as opened:
                image = ImageOps.exif_transpose(opened).convert("RGB")
                width, height = image.size
                image_format = opened.format
                exif = opened.getexif()
                exif_data = {
                    ExifTags.TAGS.get(tag, str(tag)): str(value)[:256]
                    for tag, value in exif.items()
                }
                software = exif_data.get("Software", "")
                image_hash = str(imagehash.phash(image))
                image_result["phash"] = image_hash
                image_result["details"].update({
                    "width": width,
                    "height": height,
                    "format": image_format,
                    "exif": exif_data,
                })
                grayscale = cv2.cvtColor(np.asarray(image), cv2.COLOR_RGB2GRAY)
                image_result["details"]["opencv"] = {
                    "laplacian_variance": float(cv2.Laplacian(grayscale, cv2.CV_64F).var()),
                    "edge_density": float(np.count_nonzero(cv2.Canny(grayscale, 100, 200)) / grayscale.size),
                }
                if image_format == "JPEG":
                    recompressed = BytesIO()
                    image.save(recompressed, format="JPEG", quality=90)
                    recompressed.seek(0)
                    with Image.open(recompressed) as comparison:
                        difference = ImageChops.difference(image, comparison.convert("RGB"))
                        image_result["details"]["ela_mean_error"] = float(np.asarray(difference, dtype=np.float32).mean())
                if width * height > settings.max_image_pixels:
                    image_result["score"] += 0.2
                    image_result["risk_factors"].append("excessive_resolution")
                if width < 300 or height < 300:
                    image_result["score"] += 0.12
                    image_result["risk_factors"].append("low_resolution")
                if not exif_data:
                    image_result["score"] += 0.08
                    image_result["risk_factors"].append("missing_exif")
                if software and "syntheticcamera" not in software.lower() and EDITING_SOFTWARE_PATTERN.search(software):
                    image_result["score"] += float(rule_config.get("cv_editing_software_weight", settings.cv_editing_software_weight))
                    image_result["risk_factors"].append("editing_software_metadata")
                    image_result["protocol_checks"]["editing_software_metadata"] = "review"
                    if PHOTOSHOP_GIMP_PATTERN.search(software):
                        image_result["risk_factors"].append("photoshop_gimp_metadata")

                candidates = [*known_hashes, *prior_hashes]
                if known_hashes:
                    image_result["protocol_checks"]["known_fraud_photo"] = "no_match"
                if prior_hashes:
                    image_result["protocol_checks"]["within_submission_duplicate"] = "no_match"
                for candidate in candidates:
                    try:
                        if imagehash.hex_to_hash(image_hash) - imagehash.hex_to_hash(candidate) <= settings.fraud_photo_hash_distance:
                            is_known_fraud = candidate in known_hashes
                            if is_known_fraud:
                                image_result["score"] += float(
                                    rule_config.get("cv_known_fraud_photo_weight", settings.cv_known_fraud_photo_weight)
                                )
                                image_result["risk_factors"].append("known_fraud_photo_match")
                                image_result["protocol_checks"]["known_fraud_photo"] = "review"
                            else:
                                image_result["risk_factors"].append("duplicate_media")
                                image_result["protocol_checks"]["within_submission_duplicate"] = "informational"
                            image_result["details"]["matching_hash"] = candidate
                            break
                    except (TypeError, ValueError):
                        continue

                try:
                    ocr_data = ocr_future.result() if ocr_future is not None else pytesseract.image_to_data(
                        image, lang=self.ocr_language, output_type=pytesseract.Output.DICT, timeout=4
                    )
                    ocr_text, contacts, ocr_regions = _ocr_contacts_and_regions(ocr_data)
                except (pytesseract.TesseractNotFoundError, pytesseract.TesseractError, RuntimeError):
                    ocr_text = ""
                    contacts = []
                    ocr_regions = []
                    image_result["details"]["ocr_error"] = True
                payment_details = _payment_details_in_text(ocr_text)
                payment_solicitation = PAYMENT_SOLICITATION_PATTERN.search(ocr_text) is not None
                stock_watermark = STOCK_WATERMARK_PATTERN.search(ocr_text) is not None
                image_result["ocr_text"] = _redact_card_numbers(ocr_text.strip()[:4000])
                if contacts:
                    image_result["score"] += float(rule_config.get("cv_ocr_contact_weight", settings.cv_ocr_contact_weight))
                    image_result["risk_factors"].append("contact_text_in_image")
                    image_result["details"]["ocr_contacts"] = sorted(set(contacts))[:20]
                    image_result["details"]["ocr_regions"] = ocr_regions
                    image_result["protocol_checks"]["ocr_contact"] = "review"
                if any(payment_details.values()):
                    image_result["score"] += float(rule_config.get("cv_ocr_payment_weight", settings.cv_ocr_payment_weight))
                    image_result["risk_factors"].append("payment_details_in_image")
                    image_result["details"]["ocr_payment_details"] = payment_details
                    image_result["details"]["ocr_regions"] = ocr_regions
                    image_result["protocol_checks"]["ocr_payment_details"] = "review"
                if payment_solicitation:
                    image_result["score"] += float(rule_config.get("cv_ocr_payment_weight", settings.cv_ocr_payment_weight))
                    image_result["risk_factors"].append("payment_solicitation_in_image")
                    image_result["details"]["payment_solicitation_in_image"] = True
                if stock_watermark:
                    image_result["score"] += float(rule_config.get("cv_stock_watermark_weight", settings.cv_stock_watermark_weight))
                    image_result["risk_factors"].append("stock_watermark_in_image")
                    image_result["details"]["stock_watermark_in_image"] = True
                if payment_solicitation or stock_watermark:
                    image_result["details"]["ocr_regions"] = ocr_regions
                protocol_analysis = dict(trusted_analysis or {})
                # Бюджет часу: пропускаємо необов'язкові ONNX-кроки, щоб не впертись у Celery time limit.
                out_of_time = deadline is not None and time.monotonic() >= deadline
                if out_of_time and (self.ai_detector_session is not None or self.vision_language.available):
                    image_result["details"]["time_budget_exceeded"] = True
                if self.ai_detector_session is not None and out_of_time:
                    image_result["protocol_checks"]["ai_generated_detector"] = "skipped_time_budget"
                elif self.ai_detector_session is not None:
                    try:
                        ai_prediction = self._predict_ai_generated_probability(image)
                        protocol_analysis.update(ai_prediction)
                        protocol_analysis["ai_generated_regions"] = self._locate_ai_sensitive_regions(
                            image, ai_prediction["ai_generated_probability"], deadline
                        )
                    except Exception as exc:
                        image_result["protocol_checks"]["ai_generated_detector"] = "error"
                        image_result["details"]["ai_generated_detector_error"] = type(exc).__name__
                elif self.ai_detector_error:
                    image_result["protocol_checks"]["ai_generated_detector"] = "error"
                    image_result["details"]["ai_generated_detector_error"] = self.ai_detector_error
                else:
                    image_result["details"]["ai_generated_detector"] = {
                        "status": "not_available",
                        "reason": "model_weights_missing",
                        "model_id": f"{settings.ai_image_detector_model_id}@{settings.ai_image_detector_revision}",
                    }
                vl_out_of_time = deadline is not None and time.monotonic() >= deadline
                if self.vision_language.available and listing_text.strip() and vl_out_of_time:
                    image_result["details"]["time_budget_exceeded"] = True
                    image_result["protocol_checks"]["text_image_consistency"] = "skipped_time_budget"
                elif self.vision_language.available and listing_text.strip():
                    try:
                        text_image_score = self.vision_language.score(image, listing_text)
                        if text_image_score:
                            protocol_analysis.update(text_image_score)
                        if listing_title.strip() and listing_title.strip() != listing_text.strip():
                            title_score = self.vision_language.score(image, listing_title)
                            if title_score:
                                protocol_analysis["title_image_similarity_logit"] = title_score["text_image_similarity_logit"]
                    except Exception as exc:
                        image_result["details"]["text_image_consistency_error"] = type(exc).__name__
                elif not self.vision_language.available:
                    image_result["details"]["text_image_consistency_unavailable"] = self.vision_language.error or "model_unavailable"
                self._apply_trusted_protocols(image_result, protocol_analysis, rule_config)
        except (UnidentifiedImageError, OSError, ValueError) as exc:
            image_result["score"] += 0.1
            image_result["risk_factors"].append("unreadable_media")
            image_result["details"]["decode_error"] = type(exc).__name__
        image_result["score"] = min(1.0, round(image_result["score"], 4))
        return image_result

    @staticmethod
    def _apply_trusted_protocols(
        image_result: dict[str, Any],
        analysis: dict[str, Any],
        rule_config: Optional[dict[str, Any]] = None,
    ) -> None:
        rule_config = rule_config or {}
        ai_probability = analysis.get("ai_generated_probability")
        detector_id = analysis.get("ai_detector_id")
        ai_regions = analysis.get("ai_generated_regions")
        if isinstance(ai_regions, list):
            image_result["details"]["ai_generated_regions"] = ai_regions
        if isinstance(ai_probability, (int, float)) and math.isfinite(float(ai_probability)) and detector_id:
            probability = min(1.0, max(0.0, float(ai_probability)))
            is_high = probability >= settings.cv_ai_generated_probability_threshold
            image_result["protocol_checks"]["ai_generated_detector"] = "review" if is_high else "not_flagged"
            image_result["details"]["ai_generated_detector"] = {
                "probability": probability,
                "detector_id": str(detector_id),
                "score_weight": settings.cv_ai_generated_score_weight,
            }
            if is_high:
                image_result["risk_factors"].append("ai_generation_detector_signal")
                image_result["score"] += settings.cv_ai_generated_score_weight * probability

        similarity_logit = analysis.get("text_image_similarity_logit")
        vision_model_id = analysis.get("vision_model_id")
        if isinstance(similarity_logit, (int, float)) and math.isfinite(float(similarity_logit)) and vision_model_id:
            logit = float(similarity_logit)
            threshold = float(rule_config.get("cv_text_image_mismatch_logit_threshold", settings.cv_text_image_mismatch_logit_threshold))
            is_mismatch = logit <= threshold
            consistency = {
                "similarity_logit": round(logit, 4),
                "mismatch_threshold": threshold,
                "vision_model_id": str(vision_model_id),
            }
            title_logit = analysis.get("title_image_similarity_logit")
            if isinstance(title_logit, (int, float)) and math.isfinite(float(title_logit)):
                title_threshold = float(rule_config.get("cv_title_image_mismatch_logit_threshold", settings.cv_title_image_mismatch_logit_threshold))
                consistency["title_similarity_logit"] = round(float(title_logit), 4)
                consistency["title_mismatch_threshold"] = title_threshold
                is_mismatch = is_mismatch or float(title_logit) <= title_threshold
            image_result["protocol_checks"]["text_image_consistency"] = "review" if is_mismatch else "not_flagged"
            image_result["details"]["text_image_consistency"] = consistency
            if is_mismatch:
                image_result["score"] += float(rule_config.get("cv_text_image_mismatch_weight", settings.cv_text_image_mismatch_weight))
                image_result["risk_factors"].append("text_image_mismatch_signal")

        similarity = analysis.get("text_image_similarity")
        if isinstance(similarity, (int, float)) and math.isfinite(float(similarity)) and vision_model_id:
            similarity = min(1.0, max(0.0, float(similarity)))
            is_mismatch = similarity <= settings.cv_text_image_similarity_threshold
            image_result["protocol_checks"]["text_image_consistency"] = "review" if is_mismatch else "not_flagged"
            image_result["details"]["text_image_consistency"] = {
                "similarity": similarity,
                "vision_model_id": str(vision_model_id),
            }
            if is_mismatch:
                image_result["score"] += float(rule_config.get("cv_text_image_mismatch_weight", settings.cv_text_image_mismatch_weight))
                image_result["risk_factors"].append("text_image_mismatch_signal")

        matches = analysis.get("reverse_image_matches")
        provider_id = analysis.get("reverse_image_provider_id")
        if isinstance(matches, list) and provider_id:
            matching_domains = []
            for match in matches:
                if not isinstance(match, dict) or match.get("unrelated_listing") is not True:
                    continue
                score = match.get("similarity")
                domain = match.get("source_domain")
                if (
                    isinstance(score, (int, float))
                    and math.isfinite(float(score))
                    and float(score) >= settings.cv_reverse_image_similarity_threshold
                    and isinstance(domain, str)
                    and domain.strip()
                ):
                    matching_domains.append(domain.strip()[:255])
            if matching_domains:
                image_result["protocol_checks"]["reverse_image_search"] = "review"
                image_result["details"]["reverse_image_search"] = {
                    "provider_id": str(provider_id),
                    "matching_domains": sorted(set(matching_domains)),
                }
                image_result["score"] += 0.25
                image_result["risk_factors"].append("external_image_reuse_signal")
            else:
                image_result["protocol_checks"]["reverse_image_search"] = "no_match"

    def analyze(
        self,
        media: Optional[Any],
        known_hashes: Optional[list[str]] = None,
        trusted_image_analysis: Optional[list[dict[str, Any]]] = None,
        listing_text: str = "",
        listing_title: str = "",
        rule_config: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        if media is None:
            media_items: list[Any] = []
        elif isinstance(media, (str, bytes, dict, os.PathLike)):
            media_items = [media]
        else:
            media_items = list(media)

        previous_hashes: list[str] = []
        image_results: list[dict[str, Any]] = []
        deadline = time.monotonic() + settings.cv_time_budget_seconds
        known = tuple(known_hashes or self.known_hashes)
        analysis_items = trusted_image_analysis or []
        sources = [self._image_source(item) for item in media_items]
        worker_count = max(1, min(len(sources), settings.max_images_per_submission))
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            ocr_futures = [
                executor.submit(self._ocr_source, source) if source is not None and worker_count > 1 else None
                for source, _ in sources
            ]
            for index, (source, metadata) in enumerate(sources):
                trusted_analysis = analysis_items[index] if index < len(analysis_items) else None
                result = self._inspect_image(
                    source, metadata, previous_hashes, known, trusted_analysis,
                    listing_text, listing_title, rule_config, ocr_futures[index], deadline,
                )
                image_results.append(result)
                if result.get("phash"):
                    previous_hashes.append(result["phash"])

        if len(media_items) > settings.max_images_per_submission:
            for result in image_results:
                result["risk_factors"].append("multiple_images")
        if len(media_items) > 1:
            for result in image_results:
                if result["protocol_checks"]["within_submission_duplicate"] == "not_checked":
                    result["protocol_checks"]["within_submission_duplicate"] = "no_match"
        score = 0.0
        risk_factors: set[str] = set()
        for result in image_results:
            score += result["score"]
            risk_factors.update(result["risk_factors"])
        if len(media_items) > settings.max_images_per_submission:
            score += 0.15
            risk_factors.add("multiple_images")

        return {
            "score": min(1.0, round(score, 4)),
            "risk_factors": sorted(risk_factors),
            "details": {
                "image_count": len(media_items),
                "duplicate_risk": bool(risk_factors & {"duplicate_media", "known_fraud_photo_match"}),
                "images": image_results,
                "known_hash_count": len(known),
                "time_budget_exceeded": any(
                    result["details"].get("time_budget_exceeded") for result in image_results
                ),
            },
        }


__all__ = ["CVAnalyzer"]
