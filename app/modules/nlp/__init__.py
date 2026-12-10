from __future__ import annotations

import html
import math
import re
from pathlib import Path
from typing import Any, Optional

from app.core.config import settings
from app.modules.url_inspection import inspect_listing_url

SUSPICIOUS_PATTERNS: dict[str, float] = {
    "безкоштовно": 0.18,
    "виграйте": 0.22,
    "готівка": 0.18,
    "швидко": 0.12,
    "дешевше": 0.12,
    "обмін": 0.1,
    "відправте": 0.16,
    "не дзвонити": 0.25,
    "спам": 0.2,
    "схвалення": 0.12,
    "фінансовий бонус": 0.25,
}

URGENCY_PATTERNS = (
    r"\bтерміново\b",
    r"\bнегайно\b",
    r"\bтільки сьогодні\b",
    r"\bдо кінця дня\b",
    r"\bсрочно\b",
    r"\burgent(?:ly)?\b",
    r"\bact now\b",
    r"\bпишіть\s+швидко\b",
    r"\bне\s+втрачайте\s+шанс\b",
    r"\bостанн(?:ій|я|є)\s+день\b",
    r"\bгорить\b",
    r"\bхто\s+перший\s+оплатить\b",
    r"\bfirst\s+to\s+pay\s+gets\s+it\b",
    r"\bmust\s+go\s+(?:today|tonight)\b",
    r"\bprice\s+valid\s+for\s+(?:the\s+next\s+)?\d+\s+hours?\b",
)
PREPAYMENT_PATTERNS = (
    r"\bпередоплат\w*\b",
    r"\bпередплат\w*\b",
    r"\bоплат\w*\s+(?:наперед|заздалегідь)\b",
    r"\bпереказ\w*\s+(?:гроші\s+)?на\s+карт(?:у|ку)\b",
    r"\bоплат\w*\s+на\s+карт(?:у|ку)\b",
    r"\bбронюван\w*\s+після\s+оплат\w*\b",
    r"\b(?:оплат\w*|переказ\w*)\s+(?:для|за)\s+(?:бронюван\w*|доставк\w*|оформлен\w*)",
    r"\b(?:pay|payment)\s+in\s+advance\b",
    r"\b100\s*%\s*(?:передоплат\w*|передплат\w*)\b",
    r"\b100\s*%\s+(?:upfront|advance\s+payment)\b",
    r"\bfull\s+payment\s+(?:upfront|in\s+advance)\b",
    r"\bpay\s+in\s+full\s+(?:first|before\s+shipping)\b",
    r"\bповн\w*\s+оплат\w*\s+(?:на|за)\s+карт\w*\b",
    r"\bзавдат\w*\b",
    r"\bdeposit\s+(?:required|to\s+(?:hold|reserve|lock))\b",
    r"\b(?:send|pay)\s+(?:the\s+)?shipping\s+(?:cost|fee)s?\s+first\b",
    r"\bpay\s+(?:via|with)\s+(?:zelle|cash\s*app|venmo|wise|revolut|paypal\s+friends\s*(?:and|&)\s*family|usdt|crypto(?:currency)?|gift\s+cards?)\b",
)
PREPAYMENT_NEGATION_PATTERN = re.compile(r"\b(?:без(?:\s+(?:жодної|будь-якої))?|не|no|without)\s*$", re.IGNORECASE)
SAFE_PAYMENT_EVASION_PATTERNS = (
    r"\b(?:olx|пром|prom)\s*(?:доставк\w*|оплат\w*).{0,30}(?:не\s+(?:користуюсь|працює|відправляю)|не\s+працює)\b",
    r"\b(?:без\s+(?:наложк\w*|накладн\w*)|не\s+(?:приймаю|відправляю)\s+(?:накладн\w*|cod|cash\s+on\s+delivery))\b",
    r"\b(?:no\s+platform\s+checkout|no\s+cash\s+on\s+delivery|shipping\s+feature\s+is\s+broken|don't\s+use\s+platform\s+protection)\b",
    r"\b(?:safe|platform)\s+deal.{0,30}(?:не\s+користуюсь|no|not)\b",
)
OFF_PLATFORM_TEXT_PATTERNS = (
    r"\b(?:пишіть|пиши|дзвоніть|звоніть).{0,12}\b(?:у|в|на)\s+(?:вайбер\w*|телеграм\w*|тг|телегу|whatsapp|telegram|viber|signal|instagram|інстаграм)\b",
    r"\b(?:зв'язок|зв’язок|контакт).{0,15}\b(?:тільки|лише)\s+(?:у|в|на)\s+(?:вайбер\w*|телеграм\w*|тг|whatsapp|telegram|viber|signal|instagram|інстаграм)\b",
    r"\bсобачка\s+@?[a-z0-9._]{3,}\s+(?:у|в)\s+(?:тг|телеграм\w*|вайбер\w*|instagram)\b",
    r"\b(?:сюди|тут|на\s+сайт\w*|у\s+додат\w*).{0,24}\bне\s+(?:пишіть|пиши|читаю|заходжу)\b",
    r"\b(?:повідомлення|сповіщення).{0,25}\b(?:не\s+приходять|не\s+працюють|не\s+читаю)\b",
    r"\b(?:скину|відправлю|надішлю).{0,25}\b(?:фото|відео).{0,20}\b(?:тг|телеграм|вайбер|whatsapp)\b",
    r"\b(?:для\s+швидкої\s+відповіді|швидше).{0,25}\b(?:пишіть|дзвоніть)\s+(?:на|за)\s+номер\b",
    r"\b(?:text|message|dm)\s+me\s+(?:on|via)\s+(?:whatsapp|telegram|viber|signal|instagram)\b",
    r"\b(?:i\s+don't|i\s+do\s+not)\s+(?:check|read)\s+(?:messages|chat)\s+here\b",
    r"\b(?:notifications?\s+(?:are\s+)?not\s+working|rarely\s+online\s+here)\b",
    r"\breach\s+out\s+directly\s+via\s+(?:email|sms)\b",
    r"\bcontact\s+(?:my|our)\s+(?:assistant|husband|wife|brother)\b",
)
PHISHING_DELIVERY_PATTERNS = (
    r"\bя\s+вже\s+оформив\s+доставк\w*\b",
    r"\bперейдіть\s+за\s+посиланн\w*\s+(?:для|щоб)\s+(?:отримати|отримання)\b",
    r"\b(?:верифікувати|підтвердити)\s+карт\w*\s+(?:щоб|для)\s+отримати\s+оплат\w*\b",
    r"\b(?:кур'єр|курьер)\s+забере.{0,40}(?:форм\w*|посиланн\w*)\b",
    r"\b(?:офіційн\w*|official)\s+форм\w*.{0,20}(?:повернен\w*\s+кошт\w*|refund)\b",
    r"\bi\s+already\s+paid\s+for\s+shipping.{0,40}click\s+(?:here|the\s+link)\b",
    r"\bverify\s+your\s+(?:bank\s+)?card\s+to\s+receive\s+payment\b",
    r"\bcomplete\s+(?:the\s+)?buyer\s+protection\s+form\b",
)
FINANCIAL_JOB_PATTERNS = (
    r"\bзаробіт\w*.{0,30}(?:без\s+досвіду|з\s+телефон\w*|без\s+вкладень)\b",
    r"\bробот\w*.{0,30}(?:1\s*[-–]\s*2\s+годин\w*|з\s+телефон\w*)\b",
    r"\b(?:make|earn)\s+\$?\d+\s*(?:usd|\$)?\s*/?\s*day.{0,40}(?:phone|no\s+experience)\b",
    r"\b(?:registration|training|equipment)\s+fee\s+required\b",
    r"\breceive\s+and\s+forward\s+payments\s+using\s+your\s+bank\s+account\b",
    r"\bguaranteed\s+crypto\s+returns|risk-free\s+trading\b",
)
SALE_STORY_PATTERNS = (
    r"\b(?:терміновий\s+виїзд|переїзд)\s+(?:за\s+кордон|закордон)\b",
    r"\b(?:розпродаж\s+складу|закриття\s+магазину|митний\s+конфіскат)\b",
    r"\b(?:подарували|купили\s+два).{0,30}(?:лежить\s+без\s+діла|один\s+зайвий)\b",
    r"\b(?:moving\s+overseas|store\s+liquidation|customs\s+seizure|unwanted\s+gift|estate\s+clearance|divorce\s+sale)\b",
)
PROMOTIONAL_TEMPLATE_PATTERNS = (
    r"\bідеальн\w*\s+стан\b",
    r"\bбез\s+(?:будь-яких\s+)?дефект\w*\b",
    r"\bнайкращ\w*\s+пропозиц\w*\b",
    r"\bсупер\s+ціна\b",
    r"\bунікальн\w*\s+шанс\b",
    r"\bperfect\s+condition\b",
    r"\bno\s+defects\b",
    r"\bbest\s+offer\b",
)
CONTACT_PATTERNS = (
    r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}",
    r"(?:\+?\d[\d\s().-]{7,}\d)",
    r"(?i)(?:t\.me/|telegram(?:\s|:)@?)[a-z0-9_]{3,}",
    r"(?i)(?:viber|whatsapp|signal)\s*[:@]",
    r"(?<![\w@])@[a-z0-9_]{3,}",
)
OFF_PLATFORM_CONTACT_PATTERNS = (
    *CONTACT_PATTERNS,
    r"(?i)(?:wa\.me/|viber\.click/|invite\.viber\.com/)[a-z0-9/?=&._-]+",
)
SUSPICIOUS_HOSTS = (
    "bit.ly", "bitly.com", "j.mp", "tinyurl.com", "tiny.cc", "t.co", "ow.ly", "buff.ly",
    "cutt.ly", "is.gd", "v.gd", "rebrand.ly", "short.io", "rb.gy", "lnkd.in", "clck.ru",
    "vk.cc", "qps.ru", "mrqz.me", "clc.to", "goo.su", "t.me", "telegram.me", "telegram.dog",
    "wa.me", "api.whatsapp.com", "chat.whatsapp.com", "viber.click", "invite.viber.com",
)
URL_PATTERN = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>]+")
URL_CANDIDATE_PATTERN = re.compile(
    r"(?i)(?:(?:https?://|www\.)[^\s<>]+|(?<![@\w])(?:[a-z0-9-]+\.)+(?:com\.ua|ua|com|net|org|info|xyz|top|site|online|shop|store|club|icu|buzz|surf|work|click|link|live|fun|cfd|sbs|monster|cyou|tk|ml|ga|cf|gq|ru)(?:/[^\s<>]*)?)"
)
HOMOGLYPH_TRANSLATION = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "у": "y", "к": "k", "м": "m", "т": "t", "н": "h", "в": "b", "б": "6", "з": "3"})
OBFUSCATED_LETTER_RUN = re.compile(r"(?i)(?:[a-zа-яёіїєґ][.\s/_-]){3,}[a-zа-яёіїєґ]")
NUMBER_WORDS = (
    "нуль|ноля|нульовий|один|одна|одне|одного|два|дві|три|чотири|пять|п'ять|\u043f\u2019\u044f\u0442\u044c|"
    "шість|сім|вісім|дев'ять|девять|zero|oh|one|two|three|four|five|six|seven|eight|nine"
)
PHONE_NUMBER_WORD_SEQUENCE = re.compile(rf"(?i)\b(?:{NUMBER_WORDS})(?:[\s,./-]+(?:{NUMBER_WORDS})){{6,}}\b")
TOKEN_PATTERN = re.compile(r"[a-zа-яёіїєґ0-9]+", re.IGNORECASE)
LETTER_TOKEN_PATTERN = re.compile(r"[a-zа-яёіїєґ]+", re.IGNORECASE)
LANGUAGE_VOWEL_PATTERN = re.compile(r"[aeiouyаеєиіїоуюя]", re.IGNORECASE)
KEYBOARD_MASH_PATTERNS = (
    "qwerty", "asdfgh", "zxcvbn", "йцукен", "фывапр", "ячсмить",
)
try:
    import spacy

    _SPACY_UKRAINIAN = spacy.blank("uk")
except (ImportError, ValueError):
    _SPACY_UKRAINIAN = None


def preprocess_text(text: str) -> str:
    cleaned = html.unescape(text or "")
    cleaned = re.sub(r"[\u200b-\u200f\ufeff]", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.strip().lower()


def _obfuscated_text_variants(text: str) -> list[str]:
    normalized = preprocess_text(text)
    homoglyph_normalized = normalized.translate(HOMOGLYPH_TRANSLATION)
    compacted = OBFUSCATED_LETTER_RUN.sub(
        lambda match: re.sub(r"[.\s/_-]", "", match.group(0)),
        normalized,
    )
    compacted_homoglyphs = OBFUSCATED_LETTER_RUN.sub(
        lambda match: re.sub(r"[.\s/_-]", "", match.group(0)),
        homoglyph_normalized,
    )
    return list(dict.fromkeys((normalized, homoglyph_normalized, compacted, compacted_homoglyphs)))


STOP_WORDS = {
    "і", "й", "та", "або", "але", "у", "в", "на", "до", "за", "з", "із", "для", "про", "це",
    "цей", "ця", "ці", "що", "як", "не", "ми", "ви", "вони", "я", "мені", "його", "її",
    "the", "a", "an", "and", "or", "but", "in", "on", "at", "to", "for", "of", "with", "is", "are",
}
IMPORTANT_NEGATIONS = {"не", "без", "not", "no", "never"}


def tokenize_text(text: str) -> list[str]:
    normalized = preprocess_text(text)
    if _SPACY_UKRAINIAN is not None:
        return [token.text for token in _SPACY_UKRAINIAN.tokenizer(normalized)
                if not token.is_space and (not token.is_stop or token.text in IMPORTANT_NEGATIONS)]
    return [token for token in TOKEN_PATTERN.findall(normalized) if token not in STOP_WORDS or token in IMPORTANT_NEGATIONS]


class NLPAnalyzer:
    """Rule-based TextScore with optional trained TF-IDF classifier artifact."""

    def __init__(self, model_path: str | None = None) -> None:
        self.model = None
        self.model_threshold: float | None = None
        path = Path(model_path or settings.nlp_model_path)
        if path.is_file():
            try:
                import joblib

                artifact = joblib.load(path)
                if isinstance(artifact, dict):
                    self.model = artifact.get("pipeline")
                    self.model_threshold = artifact.get("threshold")
                else:
                    self.model = artifact
            except Exception:
                self.model = None

    def analyze(
        self,
        text: Optional[str],
        title: str = "",
        rule_config: Optional[dict[str, Any]] = None,
        listing_url_analysis: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        rule_config = rule_config or {}
        listing_url_analysis = listing_url_analysis or {}
        if text is None or not str(text).strip():
            return {
                "score": 0.0,
                "risk_factors": [],
                "details": {"text_length": 0, "token_count": 0, "low_confidence": True, "model_loaded": self.model is not None},
                "risk_spans": [],
            }

        original = str(text)
        normalized = preprocess_text(original)
        normalized_title = preprocess_text(title)
        risk_text_variants = _obfuscated_text_variants(normalized)
        risk_title_variants = _obfuscated_text_variants(normalized_title)
        tokens = tokenize_text(normalized)
        risk_factors: list[str] = []
        risk_spans: list[dict[str, Any]] = []
        score = 0.0

        for phrase, weight in SUSPICIOUS_PATTERNS.items():
            for match in re.finditer(re.escape(phrase), normalized, flags=re.IGNORECASE):
                risk_factors.append(phrase)
                score += weight
                risk_spans.append({"start": match.start(), "end": match.end(), "text": match.group(0), "factor": phrase})

        template_matches = [
            match
            for pattern in PROMOTIONAL_TEMPLATE_PATTERNS
            for match in re.finditer(pattern, normalized, flags=re.IGNORECASE)
        ]
        if len(template_matches) >= 2 and len(tokens) < 20:
            risk_factors.append("promotional_template_text")
            score += float(rule_config.get("nlp_template_text_weight", settings.nlp_template_text_weight))
            risk_spans.extend({
                "start": match.start(),
                "end": match.end(),
                "text": match.group(0),
                "factor": "promotional_template_text",
            } for match in template_matches)

        prepayment_request = False
        for candidate in risk_text_variants:
            for pattern in PREPAYMENT_PATTERNS:
                match = re.search(pattern, candidate, flags=re.IGNORECASE)
                if match is None:
                    continue
                prefix = candidate[max(0, match.start() - 32):match.start()]
                if PREPAYMENT_NEGATION_PATTERN.search(prefix):
                    continue
                prepayment_request = True
                risk_factors.append("prepayment_request")
                score += float(rule_config.get("nlp_prepayment_weight", settings.nlp_prepayment_weight))
                if candidate == normalized:
                    risk_spans.append({"start": match.start(), "end": match.end(), "text": match.group(0), "factor": "prepayment_request"})
                else:
                    risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "prepayment_request"})
                break
            if prepayment_request:
                break

        safe_payment_evasion = False
        for candidate in risk_text_variants:
            match = next((re.search(pattern, candidate, flags=re.IGNORECASE) for pattern in SAFE_PAYMENT_EVASION_PATTERNS if re.search(pattern, candidate, flags=re.IGNORECASE)), None)
            if match:
                safe_payment_evasion = True
                risk_factors.append("safe_payment_evasion")
                score += float(rule_config.get("nlp_prepayment_weight", settings.nlp_prepayment_weight))
                risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "safe_payment_evasion"})
                break

        contains_urgency = False
        for candidate in risk_text_variants:
            match = next((re.search(pattern, candidate, flags=re.IGNORECASE) for pattern in URGENCY_PATTERNS if re.search(pattern, candidate, flags=re.IGNORECASE)), None)
            if match:
                contains_urgency = True
                risk_factors.append("urgency_pressure")
                score += float(rule_config.get("nlp_urgency_weight", settings.nlp_urgency_weight))
                if candidate == normalized:
                    risk_spans.append({"start": match.start(), "end": match.end(), "text": match.group(0), "factor": "urgency_pressure"})
                else:
                    risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "urgency_pressure"})
                break

        off_platform_contact = False
        for candidate in risk_text_variants:
            if PHONE_NUMBER_WORD_SEQUENCE.search(candidate):
                off_platform_contact = True
                risk_factors.extend(("obfuscated_contact", "off_platform_contact"))
                score += float(rule_config.get("nlp_off_platform_contact_weight", settings.nlp_off_platform_contact_weight))
                risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "obfuscated_contact"})
                break
        for candidate in risk_text_variants:
            for pattern in OFF_PLATFORM_TEXT_PATTERNS:
                match = re.search(pattern, candidate, flags=re.IGNORECASE)
                if match is None:
                    continue
                prefix = candidate[max(0, match.start() - 16):match.start()]
                if re.search(r"\b(?:не|no|don't|do\s+not)\s*$", prefix, flags=re.IGNORECASE):
                    continue
                off_platform_contact = True
                risk_factors.append("off_platform_contact")
                score += float(rule_config.get("nlp_off_platform_contact_weight", settings.nlp_off_platform_contact_weight))
                risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "off_platform_contact"})
                break
            if off_platform_contact:
                break
        if not off_platform_contact:
            for candidate in risk_text_variants:
                if any(re.search(pattern, candidate, flags=re.IGNORECASE) for pattern in OFF_PLATFORM_CONTACT_PATTERNS):
                    off_platform_contact = True
                    risk_factors.append("off_platform_contact")
                    score += float(rule_config.get("nlp_off_platform_contact_weight", settings.nlp_off_platform_contact_weight))
                    risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "off_platform_contact"})
                    break

        for candidate in risk_text_variants:
            match = next((re.search(pattern, candidate, flags=re.IGNORECASE) for pattern in PHISHING_DELIVERY_PATTERNS if re.search(pattern, candidate, flags=re.IGNORECASE)), None)
            if match:
                risk_factors.append("phishing_delivery_claim")
                score += float(rule_config.get("nlp_prepayment_weight", settings.nlp_prepayment_weight))
                risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "phishing_delivery_claim"})
                break

        if any(re.search(pattern, normalized, flags=re.IGNORECASE) for pattern in FINANCIAL_JOB_PATTERNS):
            risk_factors.append("financial_job_scam")
            score += float(rule_config.get("nlp_template_text_weight", settings.nlp_template_text_weight))
            risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "financial_job_scam"})

        if any(
            re.search(pattern, candidate, flags=re.IGNORECASE)
            for candidate in risk_text_variants
            for pattern in SALE_STORY_PATTERNS
        ):
            risk_factors.append("implausible_sale_story")
            score += float(rule_config.get("nlp_template_text_weight", settings.nlp_template_text_weight))
            risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "implausible_sale_story"})

        contact_in_title = False
        for candidate in risk_title_variants:
            match = next((re.search(pattern, candidate, flags=re.IGNORECASE) for pattern in CONTACT_PATTERNS if re.search(pattern, candidate, flags=re.IGNORECASE)), None)
            if match:
                contact_in_title = True
                risk_factors.append("contact_in_title")
                score += float(rule_config.get("nlp_title_contact_weight", settings.nlp_title_contact_weight))
                risk_spans.append({"start": 0, "end": len(title), "text": title, "factor": "contact_in_title", "field": "title"})
                break

        suspicious_link = False
        seen_urls: set[str] = set()
        for candidate in risk_text_variants:
            for match in URL_CANDIDATE_PATTERN.finditer(candidate):
                link = match.group(0).lower().rstrip(".,!?)]")
                try:
                    url_analysis = inspect_listing_url(link)
                except ValueError:
                    continue
                safe_url = url_analysis["safe_url"]
                if safe_url in seen_urls:
                    continue
                seen_urls.add(safe_url)
                url_factors_in_text = url_analysis["risk_factors"]
                if not url_factors_in_text:
                    continue
                suspicious_link = True
                risk_factors.extend(url_factors_in_text)
                score += float(url_analysis["score"])
                if url_analysis["critical"]:
                    risk_factors.append("url_critical_signal")
                if "url_shortener" in url_factors_in_text:
                    risk_factors.append("suspicious_link")
                    off_platform_contact = True
                    if "off_platform_contact" not in risk_factors:
                        score += float(rule_config.get("nlp_off_platform_contact_weight", settings.nlp_off_platform_contact_weight))
                        risk_factors.append("off_platform_contact")
                risk_spans.append({"start": 0, "end": len(original), "text": original, "factor": "suspicious_link"})

        model_score: float | None = None
        if self.model is not None:
            try:
                probabilities = self.model.predict_proba([normalized])[0]
                classes = list(self.model.classes_)
                positive_index = classes.index(1) if 1 in classes else classes.index("1")
                candidate = float(probabilities[positive_index])
                if math.isfinite(candidate):
                    model_score = min(1.0, max(0.0, candidate))
            except Exception:
                model_score = None

        url_factors = listing_url_analysis.get("risk_factors", [])
        if isinstance(url_factors, list):
            risk_factors.extend(factor for factor in url_factors if isinstance(factor, str))
        url_score = listing_url_analysis.get("score", 0.0)
        if isinstance(url_score, (int, float)) and math.isfinite(float(url_score)):
            score += min(1.0, max(0.0, float(url_score)))
        if listing_url_analysis.get("critical") is True:
            risk_factors.append("url_critical_signal")

        low_confidence = len(tokens) < 6
        title_words = LETTER_TOKEN_PATTERN.findall(normalized_title)
        keyboard_mash = any(pattern in normalized for pattern in KEYBOARD_MASH_PATTERNS)
        consonant_only_title = any(
            len(word) >= 5 and LANGUAGE_VOWEL_PATTERN.search(word) is None
            for word in title_words
        )
        gibberish_text = keyboard_mash or (low_confidence and consonant_only_title)
        if gibberish_text:
            risk_factors.append("gibberish_text")
            if normalized_title:
                risk_spans.append({
                    "start": 0,
                    "end": len(title),
                    "text": title,
                    "factor": "gibberish_text",
                    "field": "title",
                })
        if low_confidence:
            risk_factors.append("insufficient_text_evidence")
            score = max(score, float(rule_config.get("nlp_insufficient_text_score", settings.nlp_insufficient_text_score)))
            risk_spans.append({
                "start": 0,
                "end": len(original),
                "text": original,
                "factor": "insufficient_text_evidence",
            })

        rule_score = min(1.0, round(score, 4))
        final_score = max(rule_score, model_score or 0.0)
        return {
            "score": round(final_score, 4),
            "risk_factors": sorted(set(risk_factors)),
            "risk_spans": risk_spans,
            "details": {
                "text_length": len(original),
                "token_count": len(tokens),
                "contains_urgency": contains_urgency,
                "prepayment_request": prepayment_request,
                "off_platform_contact": off_platform_contact,
                "contact_in_title": contact_in_title,
                "suspicious_link": suspicious_link,
                "low_confidence": low_confidence,
                "gibberish_text": gibberish_text,
                "listing_url_analysis": listing_url_analysis,
                "preprocessor": "spacy-uk" if _SPACY_UKRAINIAN is not None else "regex-fallback",
                "model_loaded": self.model is not None,
                "model_score": model_score,
                "model_threshold": self.model_threshold,
                "rule_score": round(rule_score, 4),
            },
        }


__all__ = ["NLPAnalyzer"]
