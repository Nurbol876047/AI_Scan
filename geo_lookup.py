"""
Геолокация по IP сервера (ip-api.com, без ключа). Эвристика «банк vs страна».
"""

from __future__ import annotations

import re
import socket
from typing import Any, Dict, Optional, Tuple

import requests

# Для доменов с «банковской» тематикой ожидаемые регионы (очень грубо)
BANK_HOST_MARKERS = (
    "bank",
    "sber",
    "tinkoff",
    "tinkoffbank",
    "alfa",
    "vtb",
    "raiffeisen",
    "gazprombank",
    "kaspi",
    "halyk",
    "nalog",
    "gosuslugi",
)
EXPECTED_REGION_FOR_MARKER: Dict[str, Tuple[str, ...]] = {
    "sber": ("RU",),
    "sberbank": ("RU",),
    "tinkoff": ("RU",),
    "vtb": ("RU",),
    "alfabank": ("RU",),
    "nalog": ("RU",),
    "gosuslugi": ("RU",),
    "kaspi": ("KZ",),
    "halyk": ("KZ",),
}


def _flag_emoji(country_code: str) -> str:
    cc = (country_code or "").upper()
    if len(cc) != 2 or not cc.isalpha():
        return "🌍"
    a, b = ord(cc[0]) - ord("A") + 0x1F1E6, ord(cc[1]) - ord("A") + 0x1F1E6
    return chr(a) + chr(b)


def _resolve_ipv4(hostname: str) -> Optional[str]:
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        return hostname
    try:
        return socket.gethostbyname(hostname)
    except OSError:
        return None


def _geo_suspicious(host: str, country_code: str) -> Tuple[bool, Optional[str]]:
    h = host.lower()
    cc = (country_code or "").upper()
    for marker, expected in EXPECTED_REGION_FOR_MARKER.items():
        if marker in h.replace("-", ""):
            if cc and cc not in expected:
                return True, f"Тематика «{marker}», а IP зарегистрирован в стране {cc} (ожидается регион бренда)"
    if any(m in h for m in ("bank", "banking")) and cc and cc not in ("RU", "KZ", "BY", "US", "GB", "DE"):
        return True, "В домене есть bank, сервер в необычной для банков стране (эвристика)"
    return False, None


def lookup_host(hostname: str, timeout: float = 4.0) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "ip": None,
        "country": None,
        "country_code": None,
        "flag_emoji": "🌍",
        "suspicious": False,
        "suspicious_reason": None,
        "error": None,
    }
    if not hostname:
        out["error"] = "Пустой хост"
        return out

    ip = _resolve_ipv4(hostname)
    if not ip:
        out["error"] = "Не удалось получить IPv4 (DNS)"
        return out

    out["ip"] = ip
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,query",
            timeout=timeout,
        )
        data = r.json()
    except Exception as e:
        out["error"] = str(e)[:200]
        return out

    if data.get("status") != "success":
        out["error"] = data.get("message") or "ip-api error"
        return out

    out["ok"] = True
    out["country"] = data.get("country")
    out["country_code"] = data.get("countryCode")
    out["flag_emoji"] = _flag_emoji(out["country_code"] or "")

    sus, reason = _geo_suspicious(hostname, out["country_code"] or "")
    out["suspicious"] = sus
    out["suspicious_reason"] = reason
    return out
