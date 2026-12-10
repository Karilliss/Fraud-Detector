from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import socket
import time
import unicodedata
from html.parser import HTMLParser
from io import BytesIO
from pathlib import PurePosixPath
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
from typing import Any

import httpx
from PIL import Image, UnidentifiedImageError

from app.core.config import settings

LISTING_HOSTS = (
    "olx.ua", "prom.ua", "auto.ria.com", "ria.com", "shafa.ua",
    "rozetka.com.ua", "kasta.ua", "epicentrk.ua", "izi.ua",
)
IMAGE_HOSTS = (*LISTING_HOSTS, "olxcdn.com", "prom.ua", "shafastatic.net")
SHORTENER_HOSTS = {
    "bit.ly", "bitly.com", "j.mp", "tinyurl.com", "tiny.cc", "t.co", "ow.ly",
    "buff.ly", "cutt.ly", "is.gd", "v.gd", "rebrand.ly", "bl.ink", "shorturl.at",
    "shorter.me", "short.io", "rb.gy", "lnkd.in", "trib.al", "soo.gd", "u.to",
    "x.co", "clck.ru", "vk.cc", "qps.ru", "mrqz.me", "clc.to", "goo.su",
    "linktr.ee", "taplink.cc", "beacons.ai", "solo.to", "bio.link", "hoo.be",
}
BRAND_MARKERS = ("olx", "prom", "novaposhta", "ukrposhta", "rozetka", "shafa", "autoria", "auto-ria", "kasta", "epicentr", "izi")
BRAND_SPOOF_MARKERS = (
    "o1x", "0lx", "olx-ua", "olxua", "olx-delivery", "olx-dostavka", "my-olx", "ua-olx",
    "pr0m", "prom-ua", "promua", "prom-pay", "nova-poshta", "novaposhta-pay", "ukr-poshta",
)
SUSPICIOUS_TLDS = {"xyz", "top", "site", "online", "shop", "store", "club", "icu", "buzz", "click", "link", "live", "cfd", "sbs", "tk", "ml", "ga", "cf", "gq"}
REDIRECT_PARAMETERS = {"redirect", "url", "next", "target", "return_to", "goto", "r", "to"}
DANGEROUS_EXTENSIONS = {".apk", ".exe", ".msi", ".bat", ".scr", ".zip", ".rar", ".7z", ".iso", ".dmg", ".html"}
MAX_HTML_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_IMPORT_SECONDS = 6.0


class ListingImportError(ValueError):
    def __init__(self, message: str, risk_factor: str | None = None, critical: bool = False) -> None:
        super().__init__(message)
        self.risk_factor = risk_factor
        self.critical = critical


def _under_domain(host: str, domains: tuple[str, ...] | set[str]) -> bool:
    return any(host == domain or host.endswith(f".{domain}") for domain in domains)


def _is_public_host(host: str) -> bool:
    try:
        addresses = {ipaddress.ip_address(item[4][0].split("%", 1)[0]) for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        return False
    return bool(addresses) and all(address.is_global for address in addresses)


def inspect_listing_url(raw_url: str) -> dict[str, Any]:
    value = (raw_url or "").strip()
    if not value:
        raise ValueError("listing URL is empty")
    if len(value) > 2048 or any(ord(char) < 32 or char.isspace() for char in value):
        raise ValueError("listing URL is malformed")
    if re.match(r"^[a-z][a-z0-9+.-]*:", value, re.IGNORECASE) and not re.match(r"^https?://", value, re.IGNORECASE):
        scheme = value.split(":", 1)[0].lower()
        return {"safe_url": f"unsupported-scheme:{scheme[:32]}", "host": "", "score": 0.7, "risk_factors": ["url_unsafe_scheme"], "critical": True, "fetch_supported": False}
    if not re.match(r"^https?://", value, re.IGNORECASE):
        value = f"https://{value}"
    try:
        parsed = urlsplit(value)
        raw_host = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port
        ascii_host = raw_host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise ValueError("listing URL is malformed") from exc
    if not raw_host:
        raise ValueError("listing URL has no hostname")

    factors: list[str] = []
    weights: list[float] = []
    critical = False

    def flag(name: str, weight: float, hard: bool = False) -> None:
        nonlocal critical
        factors.append(name)
        weights.append(weight)
        critical = critical or hard

    if parsed.scheme.lower() != "https":
        flag("url_unsafe_scheme", 0.2)
    if parsed.username is not None or parsed.password is not None:
        flag("url_userinfo", 0.65, True)
    try:
        ipaddress.ip_address(raw_host)
        is_ip = True
    except ValueError:
        is_ip = bool(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", raw_host))
    if is_ip:
        flag("url_ip_host", 0.65, True)
    scripts = {
        "LATIN" if "LATIN" in unicodedata.name(char, "") else
        "CYRILLIC" if "CYRILLIC" in unicodedata.name(char, "") else
        "GREEK" if "GREEK" in unicodedata.name(char, "") else "OTHER"
        for char in raw_host if char.isalpha()
    }
    if "xn--" in ascii_host or len(scripts - {"OTHER"}) > 1:
        flag("url_punycode_or_homoglyph", 0.65, True)
    if port not in (None, 443):
        flag("url_nonstandard_port", 0.3)

    official_host = _under_domain(ascii_host, LISTING_HOSTS)
    shortener = _under_domain(ascii_host, SHORTENER_HOSTS)
    if shortener:
        flag("url_shortener", 0.15)
    if not official_host and not shortener:
        flag("url_unverified_host", 0.1)
    if (
        any(marker in ascii_host for marker in BRAND_MARKERS)
        or any(marker in ascii_host for marker in BRAND_SPOOF_MARKERS)
    ) and not official_host:
        flag("url_brand_spoof", 0.55, True)
    labels = ascii_host.split(".")
    if len(labels) > 4:
        flag("url_many_subdomains", 0.1)
    tld = labels[-1]
    sensitive_terms = ("pay", "payment", "delivery", "track", "safe", "order", "oplata", "dostavka", "verify")
    if tld in SUSPICIOUS_TLDS and any(term in f"{ascii_host}{parsed.path.lower()}" for term in sensitive_terms):
        flag("url_suspicious_tld", 0.25)
    if any(key.lower() in REDIRECT_PARAMETERS for key, _ in parse_qsl(parsed.query, keep_blank_values=True)):
        flag("url_redirect_parameter", 0.15)
    if re.search(r"(?i)%00|%0d|%0a", value):
        flag("url_encoded_control_chars", 0.2)
    if len(parsed.query) > 512 or re.search(r"[A-Za-z0-9_-]{100,}", parsed.query):
        flag("url_opaque_query", 0.15)
    extension = PurePosixPath(parsed.path.lower()).suffix
    if extension in DANGEROUS_EXTENSIONS and (extension != ".html" or not official_host):
        flag("url_dangerous_file", 0.6, True)

    official_root = next((domain for domain in LISTING_HOSTS if _under_domain(ascii_host, (domain,))), None)
    fetch_supported = bool(
        parsed.scheme.lower() == "https"
        and port in (None, 443)
        and official_root
        and not shortener
        and not critical
    )
    safe_url = urlunsplit((parsed.scheme.lower(), ascii_host, parsed.path[:1024], "", ""))
    return {
        "safe_url": safe_url,
        "host": ascii_host,
        "score": min(1.0, round(sum(weights), 4)),
        "risk_factors": sorted(set(factors)),
        "critical": critical,
        "fetch_supported": fetch_supported,
        "redirect_parameters": sorted({key.lower() for key, _ in parse_qsl(parsed.query, keep_blank_values=True) if key.lower() in REDIRECT_PARAMETERS}),
    }


class _ListingParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.meta: dict[str, str] = {}
        self.title_parts: list[str] = []
        self.heading_parts: list[str] = []
        self.image_urls: list[str] = []
        self.seller_profile_urls: list[str] = []
        self.description_parts: list[str] = []
        self.json_ld: list[str] = []
        self._description_depth = 0
        self._capture: str | None = None
        self._script_capture = False
        self._script_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): value or "" for key, value in attrs}
        tag_name = tag.lower()
        if self._description_depth:
            if tag_name in {"br", "hr"}:
                self.description_parts.append("\n")
            elif tag_name not in {"area", "base", "embed", "img", "input", "link", "meta", "source", "track", "wbr"}:
                self._description_depth += 1
                if tag_name in {"p", "li", "div"}:
                    self.description_parts.append("\n")
        elif tag_name == "div" and attributes.get("data-testid") == "description-box-content":
            self._description_depth = 1
        if tag.lower() == "meta":
            key = (attributes.get("property") or attributes.get("name") or "").lower()
            content = attributes.get("content", "").strip()
            if key and content:
                self.meta.setdefault(key, content)
        elif tag.lower() == "title":
            self._capture = "title"
        elif tag.lower() == "h1":
            self._capture = "h1"
        elif tag.lower() == "script" and "application/ld+json" in attributes.get("type", "").lower():
            self._script_capture = True
            self._script_parts = []
        elif tag.lower() == "a" and attributes.get("data-testid") == "user-profile-link":
            profile_url = attributes.get("href", "").strip()
            if profile_url:
                self.seller_profile_urls.append(profile_url)
        elif tag.lower() == "img":
            image_url = attributes.get("src") or attributes.get("data-src") or attributes.get("data-original")
            if image_url:
                self.image_urls.append(image_url)
            srcset = attributes.get("srcset", "")
            if srcset:
                self.image_urls.append(srcset.split(",", 1)[0].strip().split(" ", 1)[0])

    def handle_endtag(self, tag: str) -> None:
        if self._description_depth and tag.lower() not in {"area", "base", "br", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}:
            if tag.lower() in {"p", "li", "div"}:
                self.description_parts.append("\n")
            self._description_depth -= 1
        if tag.lower() in {"title", "h1"}:
            self._capture = None
        elif tag.lower() == "script" and self._script_capture:
            self.json_ld.append("".join(self._script_parts))
            self._script_parts = []
            self._script_capture = False

    def handle_data(self, data: str) -> None:
        if self._description_depth:
            self.description_parts.append(data)
        if self._capture == "title":
            self.title_parts.append(data)
        elif self._capture == "h1":
            self.heading_parts.append(data)
        if self._script_capture:
            self._script_parts.append(data)


def _text(value: Any) -> str:
    if isinstance(value, str):
        return re.sub(r"\s+", " ", value).strip()
    return ""


def _product_jsonld(values: list[str]) -> tuple[str, str, list[str]]:
    titles: list[str] = []
    descriptions: list[str] = []
    images: list[str] = []

    def walk(item: Any) -> None:
        if isinstance(item, list):
            for child in item:
                walk(child)
        elif isinstance(item, dict):
            item_type = item.get("@type", [])
            types = [item_type] if isinstance(item_type, str) else item_type if isinstance(item_type, list) else []
            if any(str(value).lower() == "product" for value in types):
                titles.append(_text(item.get("name")))
                descriptions.append(_text(item.get("description")))
                raw_images = item.get("image", [])
                raw_images = [raw_images] if isinstance(raw_images, (str, dict)) else raw_images
                for image in raw_images if isinstance(raw_images, list) else []:
                    if isinstance(image, str):
                        images.append(image)
                    elif isinstance(image, dict):
                        images.append(_text(image.get("url") or image.get("contentUrl")))
            for child in item.values():
                if isinstance(child, (dict, list)):
                    walk(child)

    for value in values:
        try:
            walk(json.loads(value))
        except (json.JSONDecodeError, TypeError):
            continue
    return next((value for value in titles if value), ""), next((value for value in descriptions if value), ""), images


def _marketplace_author_key(profile_urls: list[str], page_url: str) -> str | None:
    page_host = (urlsplit(page_url).hostname or "").lower()
    marketplace = next((domain for domain in LISTING_HOSTS if _under_domain(page_host, (domain,))), None)
    if marketplace is None:
        return None

    for profile_url in profile_urls:
        profile = urlsplit(urljoin(page_url, profile_url))
        host = (profile.hostname or "").lower()
        if profile.scheme != "https" or not host or not _under_domain(host, (marketplace,)):
            continue
        if host not in {marketplace, f"www.{marketplace}"}:
            identity = host
        else:
            segments = [segment for segment in profile.path.split("/") if segment]
            if segments and segments[0].lower() in {"uk", "ru", "en"}:
                segments = segments[1:]
            if segments and segments[-1].lower() in {"home", "ratings", "profile"}:
                segments = segments[:-1]
            if not segments:
                continue
            identity = f"{host}/{'/'.join(segments)}"
        return f"{marketplace}:{identity}"
    return None


def parse_listing_html(page_html: str, page_url: str) -> dict[str, Any]:
    parser = _ListingParser()
    parser.feed(page_html)
    json_title, json_description, json_images = _product_jsonld(parser.json_ld)
    title = next((
        _text(parser.meta.get(key))
        for key in ("og:title", "twitter:title")
        if _text(parser.meta.get(key))
    ), "") or json_title or _text(" ".join(parser.heading_parts)) or _text(" ".join(parser.title_parts))
    full_description = "\n".join(
        line for raw_line in "".join(parser.description_parts).splitlines()
        if (line := " ".join(raw_line.split()))
    ) if _under_domain((urlsplit(page_url).hostname or "").lower(), ("olx.ua",)) else ""
    description = full_description or next((
        _text(parser.meta.get(key))
        for key in ("og:description", "description", "twitter:description")
        if _text(parser.meta.get(key))
    ), "") or json_description
    raw_images = [parser.meta.get("og:image", ""), parser.meta.get("twitter:image", ""), *json_images, *parser.image_urls]
    images: list[str] = []
    for value in raw_images:
        if not value:
            continue
        candidate = urljoin(page_url, value.strip())
        parts = urlsplit(candidate)
        if parts.scheme == "https" and parts.hostname and candidate not in images:
            images.append(candidate)
    return {
        "title": title[:255],
        "description": description[:100_000],
        "image_urls": images[:12],
        "marketplace_author_key": _marketplace_author_key(parser.seller_profile_urls, page_url),
    }


def _fetch_limited(
    client: httpx.Client,
    url: str,
    allowed_hosts: tuple[str, ...],
    limit: int,
    content_types: tuple[str, ...],
    deadline: float | None = None,
    allow_cross_allowlist_redirect: bool = False,
) -> tuple[bytes, str, str, list[str]]:
    current = url
    redirects: list[str] = []
    initial_root = next((root for root in allowed_hosts if _under_domain(urlsplit(url).hostname or "", (root,))), None)
    for _ in range(MAX_REDIRECTS + 1):
        remaining = deadline - time.monotonic() if deadline is not None else 3.0
        if remaining <= 0:
            raise ListingImportError("listing import time budget exceeded")
        parts = urlsplit(current)
        host = (parts.hostname or "").lower()
        try:
            port = parts.port
        except ValueError as exc:
            raise ListingImportError("unsafe redirect target") from exc
        if parts.scheme != "https" or parts.username is not None or parts.password is not None or port not in (None, 443):
            raise ListingImportError("unsafe redirect target")
        if not host or not _under_domain(host, allowed_hosts) or not _is_public_host(host):
            raise ListingImportError("redirect target is outside the public allowlist")
        try:
            with client.stream("GET", current, timeout=min(3.0, remaining)) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get("location")
                    if not location:
                        raise ListingImportError("redirect has no location")
                    target = urljoin(current, location)
                    target_host = (urlsplit(target).hostname or "").lower()
                    same_root = bool(initial_root and _under_domain(target_host, (initial_root,)))
                    allowed_image_redirect = allow_cross_allowlist_redirect and _under_domain(target_host, allowed_hosts)
                    if not same_root and not allowed_image_redirect:
                        raise ListingImportError("cross-domain redirect blocked", "url_cross_domain_redirect", True)
                    redirects.append(inspect_listing_url(target)["safe_url"])
                    current = target
                    continue
                if response.status_code != 200:
                    raise ListingImportError(f"listing page returned HTTP {response.status_code}")
                content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                if not any(content_type.startswith(prefix) for prefix in content_types):
                    raise ListingImportError("listing response has unsupported content type")
                content_length = response.headers.get("content-length")
                if content_length:
                    try:
                        if int(content_length) > limit:
                            raise ListingImportError("listing response is too large")
                    except ValueError as exc:
                        raise ListingImportError("listing response has invalid length") from exc
                body = bytearray()
                for chunk in response.iter_bytes():
                    if deadline is not None and time.monotonic() >= deadline:
                        raise ListingImportError("listing import time budget exceeded")
                    if len(body) + len(chunk) > limit:
                        raise ListingImportError("listing response is too large")
                    body.extend(chunk)
                return bytes(body), content_type, current, redirects
        except httpx.HTTPError as exc:
            raise ListingImportError("listing page could not be fetched") from exc
    raise ListingImportError("too many listing redirects")


def fetch_listing_content(url: str) -> dict[str, Any]:
    assessment = inspect_listing_url(url)
    if not assessment["fetch_supported"]:
        raise ListingImportError("only HTTPS listings from supported marketplaces can be imported")
    raw_url = url if re.match(r"^https?://", url, re.IGNORECASE) else f"https://{url}"
    parsed_url = urlsplit(raw_url)
    host = (parsed_url.hostname or "").encode("idna").decode("ascii").lower()
    normalized_url = urlunsplit(("https", host, parsed_url.path, parsed_url.query, ""))
    deadline = time.monotonic() + MAX_IMPORT_SECONDS
    timeout = httpx.Timeout(3.0, connect=2.0)
    headers = {"User-Agent": "FraudDetector/1.0 listing import"}
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False, headers=headers) as client:
        body, _, final_url, redirects = _fetch_limited(
            client, normalized_url, LISTING_HOSTS, MAX_HTML_BYTES,
            ("text/html", "application/xhtml+xml"), deadline,
        )
        parser_result = parse_listing_html(body.decode("utf-8", errors="replace"), final_url)
        author_key = parser_result.pop("marketplace_author_key", None)
        marketplace_author_hash = hashlib.sha256(author_key.encode("utf-8")).hexdigest() if author_key else None
        images: list[dict[str, str]] = []
        seen: set[str] = set()
        for image_url in parser_result["image_urls"]:
            if time.monotonic() >= deadline:
                break
            host = (urlsplit(image_url).hostname or "").lower()
            if image_url in seen or not _under_domain(host, IMAGE_HOSTS):
                continue
            seen.add(image_url)
            try:
                image_data, content_type, final_image_url, _ = _fetch_limited(
                    client, image_url, IMAGE_HOSTS, settings.max_image_size_bytes,
                    ("image/jpeg", "image/png"), deadline, allow_cross_allowlist_redirect=True,
                )
                with Image.open(BytesIO(image_data)) as image:
                    if image.format not in {"JPEG", "PNG"} or image.width * image.height > settings.max_image_pixels:
                        continue
                    image.verify()
                extension = ".jpg" if content_type == "image/jpeg" else ".png"
                filename = PurePosixPath(urlsplit(final_image_url).path).name or f"marketplace-{len(images) + 1}{extension}"
                if PurePosixPath(filename).suffix.lower() not in {".jpg", ".jpeg", ".png"}:
                    filename = f"marketplace-{len(images) + 1}{extension}"
                images.append({
                    "filename": filename[:255],
                    "content_type": content_type,
                    "data": base64.b64encode(image_data).decode("ascii"),
                })
            except (ListingImportError, OSError, UnidentifiedImageError, ValueError):
                continue
            if len(images) >= settings.max_images_per_submission:
                break
    return {
        "title": parser_result["title"],
        "description": parser_result["description"],
        "images": images,
        "final_url": inspect_listing_url(final_url)["safe_url"],
        "redirect_chain": redirects,
        "marketplace_author_hash": marketplace_author_hash,
    }
