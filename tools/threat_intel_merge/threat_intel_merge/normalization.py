from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from difflib import SequenceMatcher
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_WHITESPACE_RE = re.compile(r"\s+")
_NON_WORD_RE = re.compile(r"[^\w\u4e00-\u9fff]+", re.UNICODE)
_CVE_RE = re.compile(
    r"^cve[_\-]?(\d{4})[_\-]?(\d{4,})$",
    re.IGNORECASE,
)
_HASH_TYPES = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512"}
_IP_TYPES = {"ip", "ip-src", "ip-dst", "src-ip", "dst-ip"}
_DOMAIN_TYPES = {"domain", "hostname", "host", "domain-name"}
_CIDR_TYPES = {"cidr", "netblock", "ip-cidr", "cidr-block"}
_IP_LIKE_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]|[0-9a-f:]+)(?:/\d{1,3})?$",
    re.IGNORECASE,
)


def normalize_text(value: object) -> str:
    text = unicodedata.normalize("NFKC", str(value or "")).casefold().strip()
    text = "".join(
        character
        for character in text
        if unicodedata.category(character) != "Cf"
    )
    return _WHITESPACE_RE.sub(" ", text)


def compact_text(value: object) -> str:
    return _NON_WORD_RE.sub("", normalize_text(value))


def normalize_indicator_type(indicator_type: object) -> str:
    return normalize_text(indicator_type).replace(" ", "-").replace("_", "-")


def _normalize_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            return None


def _normalize_url(value: str) -> str:
    candidate = value if "://" in value else f"http://{value}"
    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower() or "http"
    hostname = (parsed.hostname or "").lower().rstrip(".")
    normalized_ip = _normalize_ip(hostname)
    if normalized_ip:
        hostname = normalized_ip

    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    path = re.sub(r"/+", "/", parsed.path or "/")
    if len(path) > 1:
        path = path.rstrip("/")
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    host = hostname + (f":{port}" if port is not None else "")
    return urlunsplit((scheme, host, path, query, ""))


def normalize_indicator_value(indicator_type: object, value: object) -> str:
    normalized_type = normalize_indicator_type(indicator_type)
    text = normalize_text(value)

    if normalized_type in _HASH_TYPES:
        return text.replace(" ", "")
    if normalized_type == "cve":
        match = _CVE_RE.match(text.replace(" ", ""))
        if match:
            return f"CVE-{match.group(1)}-{match.group(2)}"
    if normalized_type in _IP_TYPES or normalized_type in _CIDR_TYPES:
        normalized_ip = _normalize_ip(text)
        if normalized_ip is not None:
            return normalized_ip
    if normalized_type != "url" and _IP_LIKE_RE.match(text):
        normalized_ip = _normalize_ip(text)
        if normalized_ip is not None:
            return normalized_ip
    if normalized_type in _DOMAIN_TYPES:
        return text.rstrip(".")
    if normalized_type == "url":
        try:
            return _normalize_url(text)
        except ValueError:
            return text
    if normalized_type in {"email", "email-src", "email-dst", "mail"}:
        return text
    return text


def indicator_fingerprint(indicator_type: object, value: object) -> str:
    return (
        f"{normalize_indicator_type(indicator_type)}:"
        f"{normalize_indicator_value(indicator_type, value)}"
    )


def indicator_fingerprints(indicators: Iterable[object]) -> set[str]:
    fingerprints: set[str] = set()
    for indicator in indicators:
        cached_fingerprint = getattr(indicator, "fingerprint", None)
        if isinstance(cached_fingerprint, str):
            fingerprints.add(cached_fingerprint)
            continue
        indicator_type = getattr(indicator, "type", None)
        indicator_value = getattr(indicator, "value", None)
        if indicator_type is None and isinstance(indicator, (tuple, list)):
            indicator_type, indicator_value = indicator[0], indicator[1]
        fingerprints.add(indicator_fingerprint(indicator_type, indicator_value))
    return fingerprints


def event_content_hash(title: object, event_type: object, indicators: Iterable[object]) -> str:
    parts = [compact_text(event_type), compact_text(title)]
    parts.extend(sorted(indicator_fingerprints(indicators)))
    digest = hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()
    return digest


def stable_hash(value: object) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def text_similarity(left: object, right: object) -> float:
    left_compact = compact_text(left)
    right_compact = compact_text(right)
    if not left_compact or not right_compact:
        return 0.0
    if left_compact == right_compact:
        return 1.0
    return SequenceMatcher(None, left_compact, right_compact).ratio()


def jaccard(left: set[str], right: set[str]) -> float:
    if not left and not right:
        return 0.0
    return len(left.intersection(right)) / len(left.union(right))
