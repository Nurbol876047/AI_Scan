"""
Признаки URL для ML-классификатора и вспомогательные метрики.
Порядок FEATURE_NAMES должен совпадать с train_model.py.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, List
from urllib.parse import ParseResult, unquote

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "account", "update", "confirm", "secure",
    "banking", "wallet", "paypal", "apple", "microsoft", "amazon",
    "suspended", "locked", "unlock", "password", "recover",
)
SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".link", ".buzz")
BRAND_SUBDOMAIN_MARKERS = (
    "paypal", "amazon", "microsoft", "apple", "google", "facebook",
    "instagram", "netflix", "bank", "visa", "icloud", "outlook",
)

FEATURE_NAMES = [
    "len_url_norm",
    "has_at",
    "double_slash_path",
    "hyphens_host_norm",
    "digit_ratio_host",
    "subdomain_depth_norm",
    "path_depth_norm",
    "keyword_score_norm",
    "is_ip",
    "suspicious_tld",
    "punycode",
    "is_https",
    "brand_hyphen_pattern",
    "entropy_host_norm",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return float(-sum((cnt / n) * math.log2(cnt / n) for cnt in c.values()))


def entropy_string(s: str) -> float:
    """Энтропия строки (для эвристики «случайный» домен)."""
    return _entropy(s)


def _keyword_hits(full_lower: str) -> int:
    return sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in full_lower)


def _brand_hyphen_pattern(host: str) -> float:
    """Поддельные поддомены вида paypal-login-secure…"""
    h = host.lower()
    if "-" not in h:
        return 0.0
    for b in BRAND_SUBDOMAIN_MARKERS:
        if b in h:
            return 1.0
    return 0.0


def extract_feature_vector(parsed: ParseResult, raw: str) -> List[float]:
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    full_lower = unquote(raw).lower()

    rest_after_scheme = raw.split("://", 1)[-1] if "://" in raw else raw
    has_at = 1.0 if "@" in rest_after_scheme else 0.0

    double_slash = 1.0 if "//" in path else 0.0

    hyphens = host.count("-")
    hyphens_host_norm = min(hyphens / 8.0, 1.0)

    digits = sum(1 for c in host if c.isdigit())
    digit_ratio = digits / max(len(host), 1)

    parts = host.split(".") if host else []
    # example.co.uk → глубина субдоменов грубо
    subdomain_depth = max(0, len(parts) - 2)
    subdomain_depth_norm = min(subdomain_depth / 5.0, 1.0)

    path_depth = len([p for p in path.split("/") if p])
    path_depth_norm = min(path_depth / 8.0, 1.0)

    kw = _keyword_hits(full_lower + " " + path.lower())
    keyword_score_norm = min(kw / 10.0, 1.0)

    is_ip = 1.0 if host and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0.0

    suspicious_tld = 0.0
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            suspicious_tld = 1.0
            break

    punycode = 1.0 if "xn--" in host else 0.0
    is_https = 1.0 if (parsed.scheme or "").lower() == "https" else 0.0

    brand_hyphen = _brand_hyphen_pattern(host)
    entropy_host_norm = min(_entropy(host) / 4.5, 1.0) if host else 0.0

    len_url_norm = min(len(raw), 500) / 500.0

    return [
        len_url_norm,
        has_at,
        double_slash,
        hyphens_host_norm,
        digit_ratio,
        subdomain_depth_norm,
        path_depth_norm,
        keyword_score_norm,
        is_ip,
        suspicious_tld,
        punycode,
        is_https,
        brand_hyphen,
        entropy_host_norm,
    ]


def feature_dict(parsed: ParseResult, raw: str) -> dict[str, float]:
    vec = extract_feature_vector(parsed, raw)
    return dict(zip(FEATURE_NAMES, vec))
