"""
Краткое объяснение риска через Generative Language API (generateContent).
Список моделей — в llm_models.py (по умолчанию 2.5/2.0; семейство 1.5 у многих ключей недоступно).
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict

import requests

from llm_models import get_model_list


def get_api_key() -> str:
    return (os.environ.get("GEMINI_API_KEY") or os.environ.get("LLM_API_KEY") or "").strip()


def _geo_for_prompt(geo: Any) -> Any:
    """Без IP — чтобы модель не тащила цифры в короткий текст для жюри."""
    if not geo or not isinstance(geo, dict) or not geo.get("ok"):
        return None
    return {
        "country": geo.get("country"),
        "country_code": geo.get("country_code"),
        "flag_emoji": geo.get("flag_emoji"),
        "suspicious": geo.get("suspicious"),
        "suspicious_reason": geo.get("suspicious_reason"),
    }


def _whois_for_prompt(w: Any) -> Any:
    if not w or not isinstance(w, dict) or not w.get("ok"):
        return None
    age = w.get("age_days")
    return {
        "domain": w.get("queried_domain"),
        "registered_approx_years_ago": round(age / 365.0, 1) if isinstance(age, int) and age >= 0 else None,
        "looks_old": isinstance(age, int) and age > 365,
    }


def _ssl_for_prompt(s: Any) -> Any:
    if not s or not isinstance(s, dict):
        return None
    return {
        "has_tls": bool(s.get("subject_cn") or s.get("issuer_cn")),
        "self_signed": s.get("self_signed"),
    }


def _fallback(ctx: Dict[str, Any]) -> Dict[str, Any]:
    score = ctx.get("risk_score", 0)
    label = ctx.get("risk_label_ru") or "оценка риска"
    reasons = ctx.get("reasons_short") or []
    ty = ctx.get("typosquat") or {}
    page = ctx.get("page_probe") or {}
    sigs = page.get("signals") or []
    w = ctx.get("whois") or {}
    old_domain = w.get("ok") and isinstance(w.get("age_days"), int) and w.get("age_days", 0) > 400

    s1 = f"Риск {score} из 100 — {label}."
    http_note = ""
    if ctx.get("url_uses_http_only"):
        http_note = (
            "Ссылка открывается по HTTP без шифрования: соединение небезопасно, данные передаются открыто. "
        )
    if ty.get("suspicious"):
        s2 = (
            http_note
            + f"Адрес похож на известное имя («{ty.get('similar_to')}») — пароли и платёжные данные сюда лучше не вводить."
        )
    elif reasons:
        s2 = http_note + "; ".join(reasons[:2]).rstrip(".") + "."
    else:
        s2 = http_note + (
            "По общим признакам срочной угрозы не видно; ссылку всё равно сверьте с официальным сайтом."
        )

    chunks = [s1, s2]
    if sigs and not ty.get("suspicious"):
        chunks.append("На странице есть формы входа — проверьте, что адрес совпадает с тем, что вы ожидали.")
    elif old_domain:
        chunks.append("Домен существует давно — это немного снижает подозрения.")

    return {"text": " ".join(chunks[:3]), "source": "fallback", "error": None}


def explain_risk(ctx: Dict[str, Any]) -> Dict[str, Any]:
    key = get_api_key()
    if not key:
        return _fallback(ctx)

    payload_user = {
        "host": ctx.get("host"),
        "url": ctx.get("url"),
        "url_uses_http_only": bool(ctx.get("url_uses_http_only")),
        "risk_score": ctx.get("risk_score"),
        "risk_label": ctx.get("risk_label_ru"),
        "reasons_short": (ctx.get("reasons_short") or [])[:5],
        "typosquat": ctx.get("typosquat"),
        "geo_country_only": _geo_for_prompt(ctx.get("geo")),
        "ml_percent": ctx.get("ml_percent"),
        "page_probe": ctx.get("page_probe"),
        "ssl_short": _ssl_for_prompt(ctx.get("ssl_certificate")),
        "whois_short": _whois_for_prompt(ctx.get("whois")),
    }

    prompt = (
        "Ты готовишь короткий комментарий для жюри конкурса и для обычного человека без IT-опыта.\n"
        "Правила:\n"
        "— Ровно 2–3 коротких предложения простым русским языком.\n"
        "— Без технических терминов: не пиши IP-адреса, «TLS», «SAN», «WHOIS», «RDAP», номера портов, «HTTP-коды».\n"
        "— Если важна страна сервера — только название страны или регион, без цифр.\n"
        "— Не перечисляй всё подряд из JSON: выбери 1–2 главных смысла (риск + на что смотреть).\n"
        "— Без markdown, без списков с дефисами, без заголовков.\n"
        "— Формулировки осторожные: «может», «похоже», «есть признаки».\n"
        "— Не упоминай нейросети, языковые модели, искусственный интеллект, облачные сервисы генерации текста, "
        "названия продуктов Google или других компаний.\n"
        "— Если url_uses_http_only: true — обязательно одной короткой фразой укажи, что по этой ссылке "
        "соединение не защищено шифрованием и вводить пароли опасно; не используй аббревиатуру TLS.\n\n"
        "Данные (JSON):\n"
        + json.dumps(payload_user, ensure_ascii=False, default=str)
        + "\n\nОтвет — только связный текст из 2–3 предложений."
    )

    body = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.25,
            "maxOutputTokens": 280,
        },
    }

    last_err = ""
    for model in get_model_list():
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            + model
            + ":generateContent?key="
            + key
        )
        try:
            r = requests.post(url, json=body, timeout=35, headers={"Content-Type": "application/json"})
            data = r.json()
            if r.status_code != 200:
                last_err = data.get("error", {}).get("message") or str(data)[:280]
                continue
            parts = (
                data.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [])
            )
            text = (parts[0].get("text") if parts else "").strip()
            if not text:
                last_err = "Пустой ответ модели " + model
                continue
            text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "", text)
            text = re.sub(r"\s{2,}", " ", text).strip()
            return {"text": text, "source": "llm", "model": model, "error": None}
        except Exception as e:
            last_err = str(e)[:220]
            continue

    return _fallback(ctx)
