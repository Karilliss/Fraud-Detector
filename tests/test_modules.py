import hashlib
from threading import Barrier
from types import SimpleNamespace

from io import BytesIO

import imagehash
from PIL import Image
import pytesseract

import imagehash
from PIL import Image

from app.core.config import settings
from app.modules import CVAnalyzer, FraudScoreAggregator, MetadataBehaviorAnalyzer, NLPAnalyzer
from app.modules.cv.vision_language import Siglip2ImageTextMatcher
from app.modules.cv import _payment_details_in_text, _redact_card_numbers
from app.modules.url_inspection import ListingImportError, LISTING_HOSTS, _fetch_limited, fetch_listing_content, inspect_listing_url, parse_listing_html
from app.modules.cv.vision_language import Siglip2ImageTextMatcher


def test_nlp_module_flags_scam_language():
    analyzer = NLPAnalyzer()
    result = analyzer.analyze("Терміново! Безкоштовно, переказ на карту, передоплата і виграйте бонус.")

    assert result["score"] >= 0.7
    assert "безкоштовно" in result["risk_factors"]
    assert "prepayment_request" in result["risk_factors"]
    assert "urgency_pressure" in result["risk_factors"]


def test_nlp_distinguishes_prepaid_request_from_safe_payment_terms():
    analyzer = NLPAnalyzer()
    risky = analyzer.analyze("Потрібна передоплата. Пишіть у Telegram: @seller")
    safe = analyzer.analyze("Без передоплати, оплата при отриманні або огляд при зустрічі")

    assert {"prepayment_request", "off_platform_contact"}.issubset(risky["risk_factors"])
    assert risky["details"]["prepayment_request"] is True
    assert risky["details"]["off_platform_contact"] is True
    assert "prepayment_request" not in safe["risk_factors"]
    assert safe["details"]["rule_score"] == 0


def test_nlp_detects_obfuscated_prepayment_and_number_words_but_not_simple_messenger_mention():
    analyzer = NLPAnalyzer()
    obfuscated = analyzer.analyze("П.е.р.е.д.о.п.л.а.т.а: нуль дев'ять вісім сім шість п'ять чотири три два один")
    safe_mention = analyzer.analyze("Є Viber, але пишіть тут через чат платформи. Без передоплати.")

    assert "prepayment_request" in obfuscated["risk_factors"]
    assert "obfuscated_contact" in obfuscated["risk_factors"]
    assert "off_platform_contact" in obfuscated["risk_factors"]
    assert "off_platform_contact" not in safe_mention["risk_factors"]
    assert "prepayment_request" not in safe_mention["risk_factors"]


def test_nlp_detects_explicit_messenger_only_and_full_upfront_payment():
    result = NLPAnalyzer().analyze("Зв'язок тільки у WhatsApp. 100% upfront payment. Оплата на карту ФОП.")
    safe = NLPAnalyzer().analyze("Є Viber, але пишіть тут через чат платформи. Без передоплати.")

    assert {"off_platform_contact", "prepayment_request"}.issubset(result["risk_factors"])
    assert "off_platform_contact" not in safe["risk_factors"]
    assert "prepayment_request" not in safe["risk_factors"]


def test_nlp_flags_platform_evasion_phishing_delivery_and_financial_job_scam():
    analyzer = NLPAnalyzer()
    payment_evasion = analyzer.analyze("OLX доставкою не відправляю, тільки 100% передоплата.")
    phishing = analyzer.analyze("Я вже оформив доставку, перейдіть за посиланням для отримання трек-номера.")
    job_scam = analyzer.analyze("Заробіток від 2000 грн на день без досвіду, робота з телефону.")
    sale_story = analyzer.analyze("Терміновий виїзд за кордон, віддаю товар за копійки сьогодні.")

    assert "safe_payment_evasion" in payment_evasion["risk_factors"]
    assert "prepayment_request" in payment_evasion["risk_factors"]
    assert "phishing_delivery_claim" in phishing["risk_factors"]
    assert "financial_job_scam" in job_scam["risk_factors"]
    assert "implausible_sale_story" in sale_story["risk_factors"]


def test_homoglyph_phishing_url_and_fake_delivery_escalate_to_dangerous():
    nlp_result = NLPAnalyzer().analyze(
        "Перейдіть за посиланням для отримання оплати: https://оlх-ua-delivery.xyz/pay",
        title="Продаж товару у хорошому стані з доставкою",
    )
    result = FraudScoreAggregator().aggregate(nlp_result=nlp_result)

    assert "phishing_delivery_claim" in nlp_result["risk_factors"]
    assert "url_brand_spoof" in nlp_result["risk_factors"]
    assert result["verdict"] == "DANGEROUS"
    assert "hard_rule_phishing_delivery" in result["risk_factors"]


def test_nlp_flags_short_promotional_template_without_flagging_detailed_listing():
    analyzer = NLPAnalyzer()
    generic = analyzer.analyze("Ідеальний стан, без дефектів, найкраща пропозиція")
    detailed = analyzer.analyze("Велосипед Trek Marlin 7, 2022 року, розмір M, гідравлічні гальма, є подряпина на рамі")

    assert "promotional_template_text" in generic["risk_factors"]
    assert generic["details"]["rule_score"] >= 0.15
    assert "promotional_template_text" not in detailed["risk_factors"]


def test_text_scanner_detects_obfuscated_marketplace_link():
    result = NLPAnalyzer().analyze(
        "Перейдіть за посиланням для отримання оплати https://o1x-ua.xyz/pay",
        title="Продаж товару у хорошому стані з доставкою",
    )

    assert "url_brand_spoof" in result["risk_factors"]
    assert "url_critical_signal" in result["risk_factors"]


def test_listing_url_inspection_flags_phishing_structures_without_fetching():
    official = inspect_listing_url("https://www.olx.ua/d/uk/obyavlenie/item")
    official_html = inspect_listing_url(
        "https://www.olx.ua/d/uk/obyavlenie/hyundai-kona-suport-pdramnik-tsapfa-povorotniy-kulak-vazhel-stupitsya-matochina-amortizator-pruzhina-richag-ta-nsh-zapchastini-hodovo-chastini-ID11Olss.html?reason=hp%7Cpromoted"
    )
    shortener = inspect_listing_url("https://bit.ly/item")
    credentials = inspect_listing_url("https://olx.ua@evil-domain.example/item")
    spoofed = inspect_listing_url("https://olx-ua-delivery.xyz/pay")
    ip_address = inspect_listing_url("http://2130706433/olx-delivery")
    redirect = inspect_listing_url("https://olx.ua/item?redirect=https://evil.example")
    punycode = inspect_listing_url("https://xn--l1aa.xn--p1ai/item")
    typo = inspect_listing_url("https://o1x-ua.xyz/safe-delivery")
    link_aggregator = inspect_listing_url("https://linktr.ee/seller")
    encoded_control = inspect_listing_url("https://shop.example/item?x=%0d%0a")
    opaque_query = inspect_listing_url(f"https://shop.example/item?token={'A' * 110}")
    html_file = inspect_listing_url("https://shop.example/buyer-protection.html")

    assert official["fetch_supported"] is True
    assert official["risk_factors"] == []
    assert official_html["fetch_supported"] is True
    assert "url_dangerous_file" not in official_html["risk_factors"]
    assert "url_shortener" in shortener["risk_factors"]
    assert shortener["fetch_supported"] is False
    assert credentials["critical"] is True
    assert "url_userinfo" in credentials["risk_factors"]
    assert spoofed["critical"] is True
    assert "url_brand_spoof" in spoofed["risk_factors"]
    assert "url_suspicious_tld" in spoofed["risk_factors"]
    assert ip_address["critical"] is True
    assert "url_unsafe_scheme" in ip_address["risk_factors"]
    assert "url_ip_host" in ip_address["risk_factors"]
    assert "url_redirect_parameter" in redirect["risk_factors"]
    assert punycode["critical"] is True
    assert "url_punycode_or_homoglyph" in punycode["risk_factors"]
    assert typo["critical"] is True
    assert "url_brand_spoof" in typo["risk_factors"]
    assert "url_suspicious_tld" in typo["risk_factors"]
    assert "url_shortener" in link_aggregator["risk_factors"]
    assert "url_encoded_control_chars" in encoded_control["risk_factors"]
    assert "url_opaque_query" in opaque_query["risk_factors"]
    assert "url_dangerous_file" in html_file["risk_factors"]


def test_listing_fetch_blocks_cross_domain_redirect(monkeypatch):
    class RedirectResponse:
        status_code = 302
        headers = {"location": "https://evil.example/collect"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeClient:
        def stream(self, method, url, **kwargs):
            return RedirectResponse()

    monkeypatch.setattr("app.modules.url_inspection._is_public_host", lambda host: True)
    try:
        _fetch_limited(FakeClient(), "https://www.olx.ua/item/1", LISTING_HOSTS, 1024, ("text/html",))
    except ListingImportError as exc:
        assert exc.critical is True
        assert exc.risk_factor == "url_cross_domain_redirect"
    else:
        raise AssertionError("cross-domain redirect must be blocked")


def test_listing_parser_extracts_open_graph_and_product_jsonld():
    html = '''<html><head>
      <meta property="og:title" content="Used phone">
      <meta property="og:description" content="Good condition">
      <script type="application/ld+json">{"@type":"Product","name":"Phone","image":"https://images.prom.ua/item.jpg"}</script>
        </head><body><h1>Other title</h1><a data-testid="user-profile-link" href="https://seller-42.olx.ua/uk/home/">Seller</a></body></html>'''

    result = parse_listing_html(html, "https://www.olx.ua/d/item")

    assert result["title"] == "Used phone"
    assert result["description"] == "Good condition"
    assert result["image_urls"] == ["https://images.prom.ua/item.jpg"]
    assert result["marketplace_author_key"] == "olx.ua:seller-42.olx.ua"


def test_listing_fetch_normalizes_bare_https_url_and_preserves_query(monkeypatch):
    requested_urls = []

    def fake_fetch(client, url, allowed_hosts, limit, content_types, *args, **kwargs):
        requested_urls.append(url)
        return b"<html><head><meta property='og:title' content='Item'><meta property='og:description' content='Details'></head></html>", "text/html", url, []

    monkeypatch.setattr("app.modules.url_inspection._fetch_limited", fake_fetch)

    result = fetch_listing_content("www.olx.ua/item?id=123")

    assert requested_urls == ["https://www.olx.ua/item?id=123"]
    assert result["title"] == "Item"
    assert result["description"] == "Details"


def test_olx_parser_prefers_full_listing_description():
    html = '''<html><head><meta property="og:description" content="Короткий опис...">
    </head><body><div data-testid="description-box-content"><p>Перший <strong>рядок</strong></p>
    <p>Другий<br>рядок</p></div></body></html>'''

    olx_result = parse_listing_html(html, "https://www.olx.ua/d/item.html")
    other_result = parse_listing_html(html, "https://prom.ua/p/item")

    assert olx_result["description"] == "Перший рядок\nДругий\nрядок"
    assert other_result["description"] == "Короткий опис..."


def test_listing_fetch_returns_only_hashed_marketplace_author_key(monkeypatch):
    html = (
        b"<html><head><meta property='og:title' content='Item'>"
        b"<meta property='og:description' content='Details'></head>"
        b"<body><a data-testid='user-profile-link' href='https://seller-42.olx.ua/uk/home/'>Seller</a></body></html>"
    )

    def fake_fetch(client, url, allowed_hosts, limit, content_types, *args, **kwargs):
        return html, "text/html", url, []

    monkeypatch.setattr("app.modules.url_inspection._fetch_limited", fake_fetch)
    result = fetch_listing_content("https://www.olx.ua/item/1")

    assert result["marketplace_author_hash"] == hashlib.sha256(b"olx.ua:seller-42.olx.ua").hexdigest()
    assert "seller-42.olx.ua" not in result["marketplace_author_hash"]


def test_critical_listing_url_risk_flows_from_nlp_to_dangerous_verdict():
    nlp_result = NLPAnalyzer().analyze(
        "A used phone in good condition with charger included.",
        title="iPhone 14",
        listing_url_analysis={"score": 0.65, "risk_factors": ["url_userinfo"], "critical": True},
    )
    result = FraudScoreAggregator().aggregate(nlp_result=nlp_result)

    assert "url_userinfo" in nlp_result["risk_factors"]
    assert result["verdict"] == "DANGEROUS"
    assert "hard_rule_critical_listing_url" in result["risk_factors"]


def test_cv_module_detects_problematic_media():
    analyzer = CVAnalyzer()
    media = {"size_bytes": 12 * 1024 * 1024, "width": 200, "height": 200}
    result = analyzer.analyze([
        {**media, "duplicate": True}
    ])
    non_duplicate = analyzer.analyze([media])

    assert result["score"] == non_duplicate["score"]
    assert "duplicate_media" in result["risk_factors"]


def test_cv_detects_and_redacts_payment_details():
    text = "Картка 4111 1111 1111 1111, оплата: https://example.test/checkout"

    assert _payment_details_in_text(text) == {"card_number": True, "payment_link": True}
    redacted = _redact_card_numbers(text)
    assert "4111 1111 1111 1111" not in redacted
    assert redacted.endswith("1111, оплата: https://example.test/checkout")


def test_cv_marks_ocr_payment_card_as_hard_rule_signal(monkeypatch, tmp_path):
    image_path = tmp_path / "payment.png"
    Image.new("RGB", (640, 480), color=(40, 100, 160)).save(image_path)
    monkeypatch.setattr(settings, "ai_image_detector_model_path", str(tmp_path / "missing-ai-model.onnx"))
    monkeypatch.setattr(pytesseract, "image_to_data", lambda *args, **kwargs: {
        "text": ["Card", "4111", "1111", "1111", "1111"],
        "page_num": [1] * 5,
        "block_num": [1] * 5,
        "par_num": [1] * 5,
        "line_num": [1] * 5,
        "left": [0, 40, 85, 130, 175],
        "top": [0] * 5,
        "width": [35] * 5,
        "height": [20] * 5,
    })
    analyzer = CVAnalyzer(vision_language_session=object(), vision_language_tokenizer=object())

    image = analyzer.analyze([str(image_path)])["details"]["images"][0]

    assert "payment_details_in_image" in image["risk_factors"]
    assert "contact_text_in_image" not in image["risk_factors"]
    assert image["details"]["ocr_payment_details"]["card_number"] is True
    assert "4111 1111 1111 1111" not in image["ocr_text"]
    assert image["protocol_checks"]["ocr_payment_details"] == "review"


def test_cv_runs_ocr_concurrently_without_losing_results(monkeypatch, tmp_path):
    image_paths = [tmp_path / "first.png", tmp_path / "second.png"]
    for image_path in image_paths:
        Image.new("RGB", (640, 480), color=(40, 100, 160)).save(image_path)
    monkeypatch.setattr(settings, "ai_image_detector_model_path", str(tmp_path / "missing-ai-model.onnx"))
    barrier = Barrier(2, timeout=5)

    def fake_ocr(image, **kwargs):
        barrier.wait()
        return {"text": ["PREPAY", "NOW"]}

    monkeypatch.setattr(pytesseract, "image_to_data", fake_ocr)
    analyzer = CVAnalyzer(vision_language_session=object(), vision_language_tokenizer=object())
    result = analyzer.analyze([str(path) for path in image_paths])

    assert len(result["details"]["images"]) == 2
    assert all("payment_solicitation_in_image" in image["risk_factors"] for image in result["details"]["images"])
    assert all(image["ocr_text"] == "PREPAY NOW" for image in result["details"]["images"])


def test_cv_flags_payment_solicitation_and_stock_watermark_in_ocr(monkeypatch, tmp_path):
    image_path = tmp_path / "ocr-text.png"
    Image.new("RGB", (640, 480), color=(40, 100, 160)).save(image_path)
    monkeypatch.setattr(settings, "ai_image_detector_model_path", str(tmp_path / "missing-ai-model.onnx"))
    monkeypatch.setattr(pytesseract, "image_to_data", lambda *args, **kwargs: {
        "text": ["PREPAY", "NOW", "Shutterstock"],
        "page_num": [1, 1, 1],
        "block_num": [1, 1, 1],
        "par_num": [1, 1, 1],
        "line_num": [1, 1, 2],
        "left": [0, 60, 0],
        "top": [0, 0, 30],
        "width": [50, 40, 100],
        "height": [20, 20, 20],
    })
    analyzer = CVAnalyzer(vision_language_session=object(), vision_language_tokenizer=object())

    image = analyzer.analyze([str(image_path)])["details"]["images"][0]

    assert {"payment_solicitation_in_image", "stock_watermark_in_image"}.issubset(image["risk_factors"])
    assert image["details"]["payment_solicitation_in_image"] is True
    assert image["details"]["stock_watermark_in_image"] is True
    assert {region["kind"] for region in image["details"]["ocr_regions"]} >= {"payment_solicitation", "stock_watermark"}


def test_cv_treats_synthetic_camera_as_safe_exif(monkeypatch, tmp_path):
    image_path = tmp_path / "camera.jpg"
    image = Image.new("RGB", (640, 480), color=(40, 100, 160))
    exif = Image.Exif()
    exif[305] = "SyntheticCamera"
    image.save(image_path, exif=exif)
    monkeypatch.setattr(settings, "ai_image_detector_model_path", str(tmp_path / "missing-ai-model.onnx"))
    monkeypatch.setattr(pytesseract, "image_to_data", lambda *args, **kwargs: {"text": []})
    analyzer = CVAnalyzer(vision_language_session=object(), vision_language_tokenizer=object())

    result = analyzer.analyze([str(image_path)])

    assert "editing_software_metadata" not in result["risk_factors"]
    assert "photoshop_gimp_metadata" not in result["risk_factors"]


def test_behavior_rules_use_configured_activity_and_session_limits():
    analyzer = MetadataBehaviorAnalyzer()
    result = analyzer.analyze(behavior={
        "submissions_1h": 5,
        "submissions_24h": 25,
        "minutes_since_last_submission": 1,
        "account_age_days": 2,
        "active_sessions": 6,
    })

    assert {
        "elevated_submission_rate",
        "new_account_activity_burst",
        "high_daily_activity",
        "rapid_repeat_submission",
        "multiple_active_sessions",
    }.issubset(result["risk_factors"])
    assert result["details"]["protocol_checks"]["multiple_active_sessions"] == "review"


def test_siglip2_matcher_returns_model_logit_and_model_identity():
    class FakeTokenizer:
        def encode(self, text):
            assert text == "listing title and description"
            return SimpleNamespace(ids=[1] * 64)

    class FakeSession:
        def run(self, output_names, inputs):
            assert output_names == ["logits_per_image"]
            assert inputs["input_ids"].shape == (1, 64)
            assert inputs["pixel_values"].shape == (1, 3, 224, 224)
            return [[-13.72]]

    matcher = Siglip2ImageTextMatcher(
        model_id="test/siglip2",
        revision="test-revision",
        session=FakeSession(),
        tokenizer=FakeTokenizer(),
    )
    result = matcher.score(Image.new("RGB", (320, 240), color=(80, 120, 160)), "listing title and description")

    assert result == {
        "text_image_similarity_logit": -13.72,
        "vision_model_id": "test/siglip2@test-revision",
    }


def test_cv_marks_low_siglip2_match_for_review(monkeypatch, tmp_path):
    class FakeTokenizer:
        def encode(self, text):
            return SimpleNamespace(ids=[1] * 64)

    class FakeSession:
        def run(self, output_names, inputs):
            assert inputs["input_ids"].shape == (1, 64)
            return [[-13.72]]

    image_path = tmp_path / "listing.png"
    Image.new("RGB", (640, 480), color=(40, 100, 160)).save(image_path)
    monkeypatch.setattr(settings, "ai_image_detector_model_path", str(tmp_path / "missing-ai-model.onnx"))
    monkeypatch.setattr(pytesseract, "image_to_data", lambda *args, **kwargs: {
        "text": [], "page_num": [], "block_num": [], "par_num": [], "line_num": [],
        "left": [], "top": [], "width": [], "height": [],
    })
    analyzer = CVAnalyzer(
        vision_language_session=FakeSession(),
        vision_language_tokenizer=FakeTokenizer(),
    )

    result = analyzer.analyze([str(image_path)], listing_text="hair mask title and description")
    image_result = result["details"]["images"][0]

    assert "text_image_mismatch_signal" in result["risk_factors"]
    assert image_result["protocol_checks"]["text_image_consistency"] == "review"
    assert image_result["details"]["text_image_consistency"]["similarity_logit"] == -13.72


def test_cv_flags_title_mismatch_even_when_combined_text_is_not_flagged(monkeypatch, tmp_path):
    class FakeTokenizer:
        def encode(self, text):
            return SimpleNamespace(ids=[1 if text == "jar opener" else 2] * 64)

    class FakeSession:
        def run(self, output_names, inputs):
            return [[-12.6369 if inputs["input_ids"][0][0] == 1 else -11.233]]

    image_path = tmp_path / "listing.png"
    Image.new("RGB", (640, 480), color=(40, 100, 160)).save(image_path)
    monkeypatch.setattr(settings, "ai_image_detector_model_path", str(tmp_path / "missing-ai-model.onnx"))
    monkeypatch.setattr(pytesseract, "image_to_data", lambda *args, **kwargs: {"text": []})
    analyzer = CVAnalyzer(vision_language_session=FakeSession(), vision_language_tokenizer=FakeTokenizer())
    result = analyzer.analyze([str(image_path)], listing_text="jar opener description", listing_title="jar opener")
    image_result = result["details"]["images"][0]
    consistency = image_result["details"]["text_image_consistency"]

    assert image_result["protocol_checks"]["text_image_consistency"] == "review"
    assert consistency["similarity_logit"] == -11.233
    assert consistency["title_similarity_logit"] == -12.6369
    assert consistency["title_mismatch_threshold"] == -12.5
    assert result["risk_factors"].count("text_image_mismatch_signal") == 1
    matching = analyzer.analyze([str(image_path)], listing_text="matching description", listing_title="matching title")
    assert matching["details"]["images"][0]["protocol_checks"]["text_image_consistency"] == "not_flagged"
    assert "text_image_mismatch_signal" not in matching["risk_factors"]


def test_ai_localizer_marks_only_score_sensitive_quadrant(monkeypatch):
    class FakeAIDetector:
        def get_inputs(self):
            return [SimpleNamespace(name="pixels")]

    analyzer = CVAnalyzer(
        ai_detector_session=FakeAIDetector(),
        vision_language_session=object(),
        vision_language_tokenizer=object(),
    )
    image = Image.new("RGB", (640, 480), color=(20, 80, 140))

    def fake_score(candidate):
        pixel = candidate.getpixel((candidate.width // 4, candidate.height // 4))
        return {"ai_generated_probability": 0.90 if pixel == (127, 127, 127) else 0.98}

    monkeypatch.setattr(analyzer, "_predict_ai_generated_probability", fake_score)
    regions = analyzer._locate_ai_sensitive_regions(image, 0.98)

    assert regions == [{
        "left": 0,
        "top": 0,
        "width": 320,
        "height": 240,
        "score_drop": 0.08,
        "masked_probability": 0.9,
    }]


def test_siglip2_matcher_returns_a_finite_text_image_logit():
    class FakeTokenizer:
        def encode(self, text):
            assert text == "listing title and description"
            return SimpleNamespace(ids=[1] * 64)

    class FakeSession:
        def run(self, output_names, inputs):
            assert output_names == ["logits_per_image"]
            assert inputs["input_ids"].shape == (1, 64)
            assert inputs["pixel_values"].shape == (1, 3, 224, 224)
            return [[-13.72]]

    matcher = Siglip2ImageTextMatcher(
        model_id="test/siglip2",
        revision="test-revision",
        session=FakeSession(),
        tokenizer=FakeTokenizer(),
    )
    result = matcher.score(Image.new("RGB", (320, 240), color=(80, 120, 160)), "listing title and description")

    assert result == {
        "text_image_similarity_logit": -13.72,
        "vision_model_id": "test/siglip2@test-revision",
    }


def test_ai_localization_marks_only_the_region_that_changes_model_score(monkeypatch):
    class FakeAIDetector:
        def get_inputs(self):
            return [SimpleNamespace(name="pixels")]

    analyzer = CVAnalyzer(
        ai_detector_session=FakeAIDetector(),
        vision_language_session=object(),
        vision_language_tokenizer=object(),
    )
    image = Image.new("RGB", (640, 480), color=(20, 80, 140))

    def fake_score(candidate):
        pixel = candidate.getpixel((candidate.width // 4, candidate.height // 4))
        probability = 0.90 if pixel == (127, 127, 127) else 0.98
        return {"ai_generated_probability": probability}

    monkeypatch.setattr(analyzer, "_predict_ai_generated_probability", fake_score)
    regions = analyzer._locate_ai_sensitive_regions(image, 0.98)

    assert regions == [{
        "left": 0,
        "top": 0,
        "width": 320,
        "height": 240,
        "score_drop": 0.08,
        "masked_probability": 0.9,
    }]


def test_metadata_behavior_module_identifies_risk_signals():
    analyzer = MetadataBehaviorAnalyzer()
    result = analyzer.analyze(
        metadata={"exif_missing": True, "source": "unknown"},
        behavior={"ip_reputation": 0.9, "is_bot": True, "suspicious_links": 2},
    )

    assert result["score"] >= 0.6
    assert "missing_exif" in result["risk_factors"]
    assert "bot_activity" in result["risk_factors"]


def test_aggregator_classifies_scores_by_thresholds():
    aggregator = FraudScoreAggregator()

    safe = aggregator.aggregate({"score": 0.05}, {"score": 0.02}, {"score": 0.02})
    suspicious = aggregator.aggregate({"score": 0.6}, {"score": 0.4}, {"score": 0.4})
    dangerous = aggregator.aggregate({"score": 0.95}, {"score": 0.8}, {"score": 0.9})

    assert safe["verdict"] == "SAFE"
    assert suspicious["verdict"] == "SUSPICIOUS"
    assert dangerous["verdict"] == "DANGEROUS"


def test_aggregator_uses_suspicious_as_minimum_for_image_text_mismatch():
    aggregator = FraudScoreAggregator(config={
        "nlp_weight": 0.45,
        "cv_weight": 0.30,
        "metadata_behavior_weight": 0.25,
        "safe_threshold": 0.35,
        "suspicious_threshold": 0.66,
    })
    mismatch = {"score": 0.1, "risk_factors": ["text_image_mismatch_signal"]}

    low = aggregator.aggregate({"score": 0.0}, mismatch, {"score": 0.0})
    high = aggregator.aggregate({"score": 1.0}, {**mismatch, "score": 1.0}, {"score": 1.0})
    no_mismatch = aggregator.aggregate({"score": 0.0}, {"score": 0.1}, {"score": 0.0})

    assert low["weighted_score"] == 0.03
    assert low["score"] == 0.36
    assert low["verdict"] == "SUSPICIOUS"
    assert "text_image_mismatch_signal" in low["risk_factors"]
    assert high["score"] == 1.0
    assert high["weighted_score"] == 1.0
    assert high["verdict"] == "DANGEROUS"
    assert no_mismatch["verdict"] == "SAFE"
    assert no_mismatch["score"] == no_mismatch["weighted_score"] == 0.03

    aggregator.config["safe_threshold"] = 0.41123
    configured = aggregator.aggregate({"score": 0.0}, mismatch, {"score": 0.0})
    assert configured["score"] == 0.4212
    assert configured["verdict"] == "SUSPICIOUS"


def test_aggregator_applies_nlp_component_thresholds():
    aggregator = FraudScoreAggregator(config={
        "nlp_weight": 0.4,
        "cv_weight": 0.35,
        "metadata_behavior_weight": 0.25,
        "safe_threshold": 0.35,
        "suspicious_threshold": 0.66,
        "nlp_suspicious_threshold": 0.65,
        "nlp_dangerous_threshold": 0.8,
    })

    suspicious = aggregator.aggregate({"score": 0.65}, {"score": 0.0}, {"score": 0.0})
    dangerous = aggregator.aggregate({"score": 0.8}, {"score": 0.0}, {"score": 0.0})

    assert suspicious["score"] == 0.36
    assert suspicious["verdict"] == "SUSPICIOUS"
    assert dangerous["score"] == 0.66
    assert dangerous["verdict"] == "DANGEROUS"


def test_aggregator_escalates_configured_hard_combinations():
    aggregator = FraudScoreAggregator(config={
        "nlp_weight": 0.4,
        "cv_weight": 0.35,
        "metadata_behavior_weight": 0.25,
        "safe_threshold": 0.35,
        "suspicious_threshold": 0.66,
    })
    behavior = {
        "score": 0.0,
        "risk_factors": [],
        "details": {"behavior_features": {"account_age_days": 2, "submissions_24h": 9}},
    }
    cases = [
        ({"risk_factors": ["prepayment_request", "off_platform_contact"]}, {}, {}),
        ({}, {"risk_factors": ["known_fraud_photo_match"]}, {}),
        ({"risk_factors": ["urgency_pressure"]}, {"risk_factors": ["photoshop_gimp_metadata"]}, {}),
        ({}, {"risk_factors": ["payment_details_in_image"]}, {}),
        ({"risk_factors": ["url_critical_signal"]}, {}, {}),
        ({"risk_factors": ["phishing_delivery_claim", "url_unverified_host"]}, {}, {}),
    ]

    for nlp, cv, behavior_result in cases:
        result = aggregator.aggregate({"score": 0.0, **nlp}, {"score": 0.0, **cv}, {"score": 0.0, **behavior_result})
        assert result["verdict"] == "DANGEROUS"
        assert result["score"] >= 0.66
        assert any(factor.startswith("hard_rule_") for factor in result["risk_factors"])


def test_generic_posting_frequency_does_not_force_dangerous_verdict():
    result = FraudScoreAggregator().aggregate(
        {"score": 0.0},
        {"score": 0.0},
        {
            "score": 0.0,
            "risk_factors": ["submission_burst", "high_daily_activity", "new_account_activity_burst"],
            "details": {"behavior_features": {"account_age_days": 1, "submissions_24h": 40}},
        },
    )

    assert result["score"] == 0
    assert result["verdict"] == "SAFE"
    assert not any(factor.startswith("hard_rule_") for factor in result["risk_factors"])


def test_nlp_detects_urgency_contacts_in_title_and_suspicious_links():
    result = NLPAnalyzer().analyze(
        "Терміново, переказ сьогодні. Деталі на https://bit.ly/offer",
        title="Продам, пишіть seller@example.com",
    )

    assert {"urgency_pressure", "contact_in_title", "suspicious_link"}.issubset(result["risk_factors"])
    assert result["details"]["contact_in_title"] is True
    assert result["details"]["suspicious_link"] is True
    assert result["risk_spans"]


def test_short_nlp_text_is_marked_low_confidence():
    result = NLPAnalyzer().analyze("Товар хороший")
    assert result["details"]["low_confidence"] is True
    assert result["score"] >= settings.nlp_insufficient_text_score
    assert settings.nlp_insufficient_text_score > settings.nlp_suspicious_threshold
    assert "insufficient_text_evidence" in result["risk_factors"]


def test_cv_matches_known_perceptual_hash(tmp_path):
    image_path = tmp_path / "listing.png"
    image = Image.new("RGB", (640, 480), color=(30, 80, 120))
    image.save(image_path)
    known_hash = str(imagehash.phash(image))

    result = CVAnalyzer(known_hashes=[known_hash]).analyze([str(image_path)])
    assert "known_fraud_photo_match" in result["risk_factors"]
    assert result["details"]["images"][0]["phash"] == known_hash


def test_cv_ocr_flags_contact_text(monkeypatch, tmp_path):
    image_path = tmp_path / "contact.png"
    Image.new("RGB", (640, 480), color=(255, 255, 255)).save(image_path)
    monkeypatch.setattr(pytesseract, "image_to_data", lambda *args, **kwargs: {
        "text": ["Call", "me", "+1", "202", "555", "0147"],
        "page_num": [1] * 6,
        "block_num": [1] * 6,
        "par_num": [1] * 6,
        "line_num": [1] * 6,
        "left": [20, 45, 70, 90, 110, 130],
        "top": [30] * 6,
        "width": [20, 18, 15, 15, 15, 15],
        "height": [12] * 6,
    })

    result = CVAnalyzer().analyze([{"path": str(image_path)}])

    assert "contact_text_in_image" in result["risk_factors"]
    assert "+1 202 555 0147" in result["details"]["images"][0]["details"]["ocr_contacts"]
    assert result["details"]["images"][0]["details"]["ocr_regions"][0]["left"] == 20


def test_metadata_behavior_scores_submission_burst():
    result = MetadataBehaviorAnalyzer().analyze(
        behavior={"submissions_1h": 12, "submissions_24h": 55, "minutes_since_last_submission": 1}
    )
    assert result["score"] >= 0.5
    assert "submission_burst" in result["risk_factors"]
    assert "high_daily_activity" in result["risk_factors"]


def test_nlp_flags_contacts_in_title_urgency_and_suspicious_links():
    result = NLPAnalyzer().analyze(
        "Терміново, переказ сьогодні. Деталі на https://bit.ly/offer",
        title="Продам, пишіть seller@example.com",
    )

    assert {"urgency_pressure", "contact_in_title", "suspicious_link"}.issubset(result["risk_factors"])
    assert result["details"]["contact_in_title"] is True
    assert result["details"]["suspicious_link"] is True
    assert result["risk_spans"]


def test_short_nlp_text_sets_low_confidence_flag():
    result = NLPAnalyzer().analyze("Товар хороший")

    assert result["details"]["low_confidence"] is True
    assert result["score"] >= settings.nlp_suspicious_threshold
    assert "insufficient_text_evidence" in result["risk_factors"]


def test_low_confidence_text_cannot_aggregate_to_safe():
    nlp_result = NLPAnalyzer().analyze("random item description", title="xqjvz")
    result = FraudScoreAggregator().aggregate(nlp_result=nlp_result)

    assert result["verdict"] == "DANGEROUS"
    assert result["score"] >= settings.fraud_threshold_suspicious
    assert "insufficient_text_evidence" in result["risk_factors"]
    assert "hard_rule_gibberish_text" in result["risk_factors"]


def test_short_title_with_vowels_is_not_classified_as_gibberish():
    result = NLPAnalyzer().analyze("Good condition", title="iPhone")

    assert result["details"]["low_confidence"] is True
    assert result["details"]["gibberish_text"] is False
    assert "gibberish_text" not in result["risk_factors"]


def test_cv_matches_known_perceptual_hash(tmp_path):
    image_path = tmp_path / "listing.png"
    image = Image.new("RGB", (640, 480), color=(30, 80, 120))
    image.save(image_path)
    known_hash = str(imagehash.phash(image))

    result = CVAnalyzer(known_hashes=[known_hash]).analyze([str(image_path)])

    assert "known_fraud_photo_match" in result["risk_factors"]
    assert result["details"]["images"][0]["phash"] == known_hash


def test_behavior_activity_burst_is_informational_and_not_scored():
    analyzer = MetadataBehaviorAnalyzer()
    analyzer.model = None
    result = analyzer.analyze(
        behavior={"submissions_1h": 12, "submissions_24h": 55, "minutes_since_last_submission": 1}
    )

    assert result["score"] == 0
    assert "submission_burst" in result["risk_factors"]
    assert "high_daily_activity" in result["risk_factors"]
    assert result["details"]["protocol_checks"]["submission_burst"] == "informational"


def test_posting_frequency_does_not_trigger_isolation_forest_score():
    class FrequencyOnlyModel:
        def decision_function(self, feature_rows):
            features = feature_rows[0]
            return [-1.0 if features[0] >= 5 or features[1] >= 10 or features[2] < 2 else 0.0]

        def predict(self, feature_rows):
            features = feature_rows[0]
            return [-1 if features[0] >= 5 or features[1] >= 10 or features[2] < 2 else 1]

    analyzer = MetadataBehaviorAnalyzer()
    analyzer.model = FrequencyOnlyModel()
    analyzer.model_threshold = 0.1
    result = analyzer.analyze(behavior={
        "submissions_1h": 12,
        "submissions_24h": 30,
        "minutes_since_last_submission": 1,
        "account_age_days": 30,
    })

    assert result["score"] == 0
    assert "isolation_forest_anomaly" not in result["risk_factors"]


def test_same_marketplace_author_threshold_adds_configured_score(tmp_path):
    analyzer = MetadataBehaviorAnalyzer(model_path=str(tmp_path / "missing.joblib"))
    threshold = settings.behavior_same_author_listings_per_24h_threshold
    below_threshold = analyzer.analyze(behavior={"marketplace_author_submissions_24h": threshold - 1})
    at_threshold = analyzer.analyze(behavior={"marketplace_author_submissions_24h": threshold})

    assert below_threshold["score"] == 0
    assert "same_marketplace_author_volume" not in below_threshold["risk_factors"]
    assert at_threshold["score"] == settings.behavior_same_author_listings_weight
    assert "same_marketplace_author_volume" in at_threshold["risk_factors"]


def test_behavior_protocols_flag_compound_bursts_and_reused_text_or_contact():
    result = MetadataBehaviorAnalyzer().analyze(
        behavior={
            "account_age_days": 2,
            "submissions_1h": 5,
            "submissions_24h": 3,
            "minutes_since_last_submission": 1,
            "text_reuse_count": 2,
            "contact_reuse_count": 3,
            "photo_reuse_count": 1,
        }
    )

    assert {
        "new_account_activity_burst",
        "rapid_repeat_submission",
        "reused_listing_text",
        "reused_contact",
        "reused_photo",
    }.issubset(result["risk_factors"])
    assert result["details"]["protocol_checks"]["new_account_burst"] == "informational"
    assert result["details"]["protocol_checks"]["reused_contact"] == "review"
    assert result["details"]["protocol_checks"]["reused_photo"] == "informational"


def test_reused_photo_does_not_increase_behavior_score_or_model_anomaly(tmp_path):
    class PhotoReuseOnlyModel:
        def decision_function(self, feature_rows):
            return [-1.0 if feature_rows[0][-1] else 0.0]

        def predict(self, feature_rows):
            return [-1 if feature_rows[0][-1] else 1]

    analyzer = MetadataBehaviorAnalyzer(model_path=str(tmp_path / "missing.joblib"))
    analyzer.model = PhotoReuseOnlyModel()
    analyzer.model_threshold = 0.1
    baseline = analyzer.analyze(behavior={"photo_reuse_count": 0})
    repeated = analyzer.analyze(behavior={"photo_reuse_count": settings.behavior_reused_photo_threshold})

    assert repeated["score"] == baseline["score"]
    assert "reused_photo" in repeated["risk_factors"]
    assert "isolation_forest_anomaly" not in repeated["risk_factors"]
    assert repeated["details"]["behavior_features"]["photo_reuse_count"] == settings.behavior_reused_photo_threshold
    assert repeated["details"]["protocol_checks"]["reused_photo"] == "informational"


def test_cv_protocols_distinguish_unavailable_detectors_from_trusted_signals(monkeypatch, tmp_path):
    image_path = tmp_path / "listing.png"
    Image.new("RGB", (640, 480), color=(30, 80, 120)).save(image_path)
    monkeypatch.setattr(pytesseract, "image_to_string", lambda *args, **kwargs: "")
    monkeypatch.setattr(settings, "ai_image_detector_model_path", str(tmp_path / "missing.onnx"))
    analyzer = CVAnalyzer()

    unavailable = analyzer.analyze([str(image_path)])
    protocols = unavailable["details"]["images"][0]["protocol_checks"]
    assert protocols["ai_generated_detector"] == "not_available"
    assert protocols["reverse_image_search"] == "not_available"
    assert protocols["text_image_consistency"] == "not_available"

    exact_duplicate = analyzer.analyze([{
        "path": str(image_path),
        "duplicate": True,
        "duplicate_kind": "prior_submission_exact_sha256",
    }])
    assert exact_duplicate["details"]["images"][0]["protocol_checks"]["prior_upload_exact_sha256"] == "informational"

    reviewed = analyzer.analyze(
        [str(image_path)],
        trusted_image_analysis=[{
            "ai_generated_probability": 0.98,
            "ai_detector_id": "detector-test-v1",
            "text_image_similarity": 0.1,
            "vision_model_id": "vision-test-v1",
            "reverse_image_matches": [{
                "unrelated_listing": True,
                "similarity": 0.99,
                "source_domain": "example.org",
            }],
            "reverse_image_provider_id": "reverse-test-v1",
        }],
    )
    reviewed_protocols = reviewed["details"]["images"][0]["protocol_checks"]
    assert reviewed_protocols["ai_generated_detector"] == "review"
    assert reviewed_protocols["text_image_consistency"] == "review"
    assert reviewed_protocols["reverse_image_search"] == "review"
    assert {
        "ai_generation_detector_signal",
        "text_image_mismatch_signal",
        "external_image_reuse_signal",
    }.issubset(reviewed["risk_factors"])


def test_ai_image_detector_runs_cpu_session_and_flags_high_probability(monkeypatch, tmp_path):
    image_path = tmp_path / "art.png"
    Image.new("RGB", (640, 480), color=(150, 80, 120)).save(image_path)
    monkeypatch.setattr(pytesseract, "image_to_string", lambda *args, **kwargs: "")

    class FakeSession:
        def get_inputs(self):
            return [SimpleNamespace(name="pixel_values")]

        def run(self, output_names, inputs):
            assert inputs["pixel_values"].shape == (1, 3, 224, 224)
            return [[[5.0, 0.0]]]

    result = CVAnalyzer(ai_detector_session=FakeSession()).analyze([str(image_path)])
    image_result = result["details"]["images"][0]

    assert image_result["protocol_checks"]["ai_generated_detector"] == "review"
    assert image_result["details"]["ai_generated_detector"]["probability"] > 0.9
    assert image_result["details"]["ai_generated_detector"]["score_weight"] == 0.0
    assert result["score"] < 0.25
    assert "ai_generation_detector_signal" in result["risk_factors"]


def test_cv_skips_optional_onnx_checks_when_time_budget_is_exhausted(monkeypatch, tmp_path):
    class FakeAIDetector:
        def get_inputs(self):
            return [SimpleNamespace(name="pixels")]

        def run(self, *args, **kwargs):
            raise AssertionError("AI detector must not run after the time budget is exhausted")

    class FakeSession:
        def run(self, *args, **kwargs):
            raise AssertionError("vision-language must not run after the time budget is exhausted")

    class FakeTokenizer:
        def encode(self, text):
            return SimpleNamespace(ids=[1] * 64)

    image_path = tmp_path / "listing.png"
    Image.new("RGB", (640, 480), color=(40, 100, 160)).save(image_path)
    monkeypatch.setattr(settings, "cv_time_budget_seconds", 0.0)
    monkeypatch.setattr(pytesseract, "image_to_data", lambda *args, **kwargs: {"text": []})
    analyzer = CVAnalyzer(
        ai_detector_session=FakeAIDetector(),
        vision_language_session=FakeSession(),
        vision_language_tokenizer=FakeTokenizer(),
    )

    result = analyzer.analyze([str(image_path)], listing_text="jar opener", listing_title="jar opener")
    checks = result["details"]["images"][0]["protocol_checks"]

    assert checks["ai_generated_detector"] == "skipped_time_budget"
    assert checks["text_image_consistency"] == "skipped_time_budget"
    assert result["details"]["time_budget_exceeded"] is True
    assert result["details"]["images"][0]["phash"]

def test_isolation_forest_is_skipped_when_submitter_behavior_is_excluded():
    class AlwaysAnomalousModel:
        def decision_function(self, rows):
            return [-0.9]

        def predict(self, rows):
            return [-1]

    analyzer = MetadataBehaviorAnalyzer()
    analyzer.model = AlwaysAnomalousModel()
    analyzer.model_threshold = 0.1
    behavior = {"submissions_1h": 1, "submissions_24h": 1, "image_count": 1}

    flagged = analyzer.analyze(metadata={}, behavior=behavior, media=[])
    skipped = analyzer.analyze(metadata={}, behavior={**behavior, "submitter_behavior_excluded": True}, media=[])

    assert "isolation_forest_anomaly" in flagged["risk_factors"]
    assert "isolation_forest_anomaly" not in skipped["risk_factors"]
    assert skipped["details"]["isolation_forest_skipped"] == "submitter_behavior_excluded"
