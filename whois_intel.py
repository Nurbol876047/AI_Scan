"""
Возраст домена: python-whois + разбор нескольких полей + RDAP (fallback без порта 43).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple

import requests

RDAP_TIMEOUT = 12.0


def _strip_trailing_paren_zone(s: str) -> str:
    """Убирает хвост вида « (GMT+0:00) », « (UTC) » — python-whois его не парсит."""
    s = s.strip()
    for _ in range(4):
        s2 = re.sub(r"\s*\([^)]+\)\s*$", "", s)
        if s2 == s:
            break
        s = s2.strip()
    return s


def _parse_any_date(val: Any) -> Optional[datetime]:
    if val is None:
        return None
    if isinstance(val, list):
        best: Optional[datetime] = None
        for item in val:
            dt = _parse_any_date(item)
            if dt and (best is None or dt < best):
                best = dt
        return best
    if isinstance(val, datetime):
        dt = val
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    if isinstance(val, str):
        s = val.strip().replace("Z", "+00:00")
        s = _strip_trailing_paren_zone(s)
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
        for fmt, ln in (("%Y-%m-%dT%H:%M:%S", 19), ("%Y-%m-%d %H:%M:%S", 19), ("%Y-%m-%d", 10)):
            try:
                dt = datetime.strptime(s[:ln], fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def _dates_from_whois_object(w: Any) -> List[datetime]:
    out: List[datetime] = []
    for key in (
        "creation_date",
        "registered",
        "created",
        "registration_date",
        "domain_date",
        "date_created",
    ):
        if hasattr(w, key):
            dt = _parse_any_date(getattr(w, key))
            if dt:
                out.append(dt)
    if hasattr(w, "__dict__"):
        for _k, v in w.__dict__.items():
            if "date" in str(_k).lower() or "creat" in str(_k).lower():
                dt = _parse_any_date(v)
                if dt:
                    out.append(dt)
    text = getattr(w, "text", None) or ""
    if isinstance(text, list):
        text = "\n".join(str(x) for x in text)
    if isinstance(text, str) and text:
        for m in re.finditer(
            r"(?i)(?:Creation Date|Registered on|Created|Registration Time)\s*:\s*([^\n\r]+)",
            text,
        ):
            dt = _parse_any_date(m.group(1).strip())
            if dt:
                out.append(dt)
    return out


def _dates_from_raw_whois_text(text: str) -> List[datetime]:
    """Разбор сырого ответа WHOIS, если библиотека упала на дате."""
    out: List[datetime] = []
    if not text or not isinstance(text, str):
        return out
    for m in re.finditer(
        r"(?i)(?:Creation Date|Registered on|Created(?:\s+on)?|Registration Time|Registered)\s*:\s*([^\n\r]+)",
        text,
    ):
        dt = _parse_any_date(m.group(1).strip())
        if dt:
            out.append(dt)
    return out


def _raw_whois_lookup(domain: str) -> Optional[str]:
    try:
        from whois.whois import NICClient  # type: ignore

        nic = NICClient()
        t = nic.whois_lookup(None, domain, 0, quiet=True, ignore_socket_errors=True, timeout=14)
        return t if t else None
    except Exception:
        return None


def rdap_creation_date(domain: str) -> Optional[datetime]:
    """Дата регистрации через RDAP (rdap.org bootstrap)."""
    domain = (domain or "").strip().lower()
    if not domain or ".." in domain:
        return None
    url = f"https://rdap.org/domain/{domain}"
    try:
        r = requests.get(
            url,
            timeout=RDAP_TIMEOUT,
            headers={"Accept": "application/rdap+json, application/json"},
            allow_redirects=True,
        )
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:
        return None

    events = data.get("events") or []
    for ev in events:
        act = (ev.get("eventAction") or "").lower()
        if act in ("registration", "registered"):
            ds = ev.get("eventDate")
            dt = _parse_any_date(ds)
            if dt:
                return dt
    for ev in events:
        ds = ev.get("eventDate")
        act = (ev.get("eventAction") or "").lower()
        if "registr" in act and ds:
            dt = _parse_any_date(ds)
            if dt:
                return dt
    return None


def get_domain_creation_best_effort(domain: str) -> Tuple[Optional[datetime], Optional[str], str]:
    """
    Возвращает (dt, error_message, source) где source in whois, rdap, none.
    """
    domain = (domain or "").strip().lower()
    if not domain:
        return None, "Пустой домен", "none"

    try:
        import whois  # type: ignore
        from whois.exceptions import WhoisUnknownDateFormatError  # type: ignore
    except ImportError:
        dt = rdap_creation_date(domain)
        if dt:
            return dt, None, "rdap"
        return None, "Модуль python-whois не установлен", "none"

    try:
        w = whois.whois(domain)
    except WhoisUnknownDateFormatError:
        raw = _raw_whois_lookup(domain)
        if raw:
            dates = _dates_from_raw_whois_text(raw)
            if dates:
                return min(dates), None, "whois"
        dt = rdap_creation_date(domain)
        if dt:
            return dt, None, "rdap"
        return None, "Не удалось разобрать дату в ответе WHOIS (попробуйте позже или другой TLD)", "none"
    except Exception as e:
        raw = _raw_whois_lookup(domain)
        if raw:
            dates = _dates_from_raw_whois_text(raw)
            if dates:
                return min(dates), None, "whois"
        dt = rdap_creation_date(domain)
        if dt:
            return dt, None, "rdap"
        return None, str(e)[:220], "none"

    dates = _dates_from_whois_object(w)
    if dates:
        earliest = min(dates)
        return earliest, None, "whois"

    dt = rdap_creation_date(domain)
    if dt:
        return dt, None, "rdap"

    return None, "Дата создания в WHOIS/RDAP недоступна", "none"
