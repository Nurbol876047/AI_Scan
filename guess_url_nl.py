"""
Подбор URL по свободной фразе (голос без «точки»): эвристики и разбор текста.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Pattern, Tuple
from urllib.parse import urlparse

import requests

from gemini_explain import get_api_key
from llm_models import get_model_list


# (регулярка по фразе, официальный URL для проверки)
_HINTS: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"каспи|kaspi|kаспи", re.I), "https://kaspi.kz"),
    (re.compile(r"халык|halyk|народный\s*банк", re.I), "https://halyk.kz"),
    (re.compile(r"фридом\s*финанс|freedom\s*finance|ffins|ffin", re.I), "https://ffin.kz"),
    (re.compile(r"евразийск|eurasian|евразийский\s*банк", re.I), "https://eubank.kz"),
    (re.compile(r"home\s*credit|хоум\s*кредит", re.I), "https://homecredit.kz"),
    (re.compile(r"сбер|sber", re.I), "https://www.sberbank.ru"),
    (re.compile(r"тинькофф|tinkoff|т-банк|tbank", re.I), "https://www.tbank.ru"),
    (re.compile(r"альфа|alfa\s*банк", re.I), "https://alfabank.ru"),
    (re.compile(r"втб|vtb", re.I), "https://www.vtb.ru"),
    (re.compile(r"google", re.I), "https://www.google.com"),
    (re.compile(r"яндекс|yandex", re.I), "https://ya.ru"),
    (re.compile(r"mail\.ru|майл", re.I), "https://mail.ru"),
    (re.compile(r"netlify", re.I), "https://www.netlify.com"),
    (re.compile(r"озон|ozon", re.I), "https://www.ozon.ru"),
    (re.compile(r"wildberries|вайлдберис|вб\s*шоп", re.I), "https://www.wildberries.ru"),
]


def _spoken_dot_to_url(text: str) -> Optional[str]:
    """
    «kaspi точка kz» / «google точка com» → https://...
    Только латиница в частях домена.
    """
    m = re.search(
        r"([a-z0-9][-a-z0-9]*)\s+точка\s+([a-z]{2,24})\b",
        text,
        re.I,
    )
    if not m:
        return None
    return f"https://{m.group(1).lower()}.{m.group(2).lower()}"


def _hint_match(text: str) -> Optional[str]:
    for pat, url in _HINTS:
        if pat.search(text):
            return url
    return _spoken_dot_to_url(text)


def _is_valid_http_url(url: str) -> bool:
    try:
        p = urlparse(url)
        host = (p.netloc or "").lower().split("@")[-1]
        if not host or "." not in host:
            return False
        if len(host) < 4:
            return False
        # отсекаем «https://www.» без домена
        parts = host.split(".")
        if len(parts) < 2 or not parts[-1]:
            return False
        return True
    except Exception:
        return False


def _normalize_one_line(s: str) -> Optional[str]:
    s = (s or "").strip().strip("`\"'").strip()
    if not s or s.upper() == "НЕТ" or s.lower() in ("no", "none", "n/a"):
        return None
    first = s.split()[0] if s.split() else s
    if first.startswith("http://") or first.startswith("https://"):
        if _is_valid_http_url(first):
            return first
        return None
    if re.match(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,24}$", s, re.I):
        cand = "https://" + s.lower()
        if _is_valid_http_url(cand):
            return cand
        return None
    return None


def _extract_url_from_model_text(raw: str) -> Optional[str]:
    """Модель могла добавить пояснение — вытаскиваем первый валидный https URL."""
    if not raw:
        return None
    raw = raw.strip()
    m = re.search(r"https?://[^\s\]`\"'<>]+", raw, re.I)
    if m:
        u = m.group(0).rstrip(").,;]")
        return _normalize_one_line(u)
    return _normalize_one_line(raw)


def _llm_guess_url(text: str) -> Optional[str]:
    key = get_api_key()
    if not key:
        return None

    prompt = (
        "Ты подбираешь один официальный веб-адрес для автоматической проверки ссылки на фишинг.\n\n"
        "Вход — фраза с голоса (возможны ошибки распознавания, лишние слова: «сайт», «проверь», «отсканируй»). "
        "Пользователь НЕ обязан говорить «точка» в домене — ты сам восстанавливаешь нормальный URL.\n\n"
        "Сделай так:\n"
        "1) Пойми, какая организация или сервис имеется в виду (банк, вуз, магазин, госорган, соцсеть — любая страна, чаще РФ/Казахстан).\n"
        "2) Выбери главный официальный сайт (https). Для вузов — реальный домен вуза; если формулировка неясная, выбери наиболее вероятный вариант по смыслу.\n"
        "3) Ответ — РОВНО одна строка: полный URL, начинающийся с https://\n"
        "4) Без кавычек, без markdown, без слов до/после. Если абсолютно нельзя — одно слово: НЕТ\n\n"
        "Фраза:\n"
        + text[:1200]
    )

    body = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.15, "maxOutputTokens": 256},
    }

    for model in get_model_list():
        url_api = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            + model
            + ":generateContent?key="
            + key
        )
        try:
            r = requests.post(url_api, json=body, timeout=35, headers={"Content-Type": "application/json"})
            data = r.json()
            if r.status_code != 200:
                continue
            cands = data.get("candidates") or []
            if not cands:
                continue
            parts = (cands[0].get("content") or {}).get("parts") or []
            raw = (parts[0].get("text") if parts else "").strip()
            norm = _extract_url_from_model_text(raw) or _normalize_one_line(raw)
            if norm:
                return norm
        except Exception:
            continue

    return None


def guess_url_from_speech(text: str) -> Dict[str, Any]:
    text = (text or "").strip()
    if not text:
        return {"ok": False, "error": "Пустой текст"}

    # Сначала разбор свободной фразы; затем быстрые подсказки по шаблонам.
    guessed = _llm_guess_url(text)
    if guessed:
        return {"ok": True, "url": guessed}

    hinted = _hint_match(text)
    if hinted:
        return {"ok": True, "url": hinted}

    return {"ok": False, "error": "Не удалось определить сайт"}
