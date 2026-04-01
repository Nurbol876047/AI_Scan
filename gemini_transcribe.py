"""
Распознавание речи: аудио → generateContent (тот же API-ключ, что и для объяснений).
"""

from __future__ import annotations

import base64
import re
from typing import Any, Dict

import requests

from gemini_explain import get_api_key
from llm_models import get_model_list

MAX_AUDIO_BYTES = 5 * 1024 * 1024


def transcribe_audio_base64(audio_b64: str, mime_type: str) -> Dict[str, Any]:
    key = get_api_key()
    if not key:
        return {
            "ok": False,
            "error": "Серверное распознавание речи недоступно.",
        }

    if not audio_b64 or not isinstance(audio_b64, str):
        return {"ok": False, "error": "Пустое аудио"}

    audio_b64 = re.sub(r"\s+", "", audio_b64)

    try:
        raw = base64.b64decode(audio_b64, validate=True)
    except Exception:
        return {"ok": False, "error": "Некорректное кодирование аудио"}

    if len(raw) < 200:
        return {"ok": False, "error": "Слишком короткая запись"}
    if len(raw) > MAX_AUDIO_BYTES:
        return {"ok": False, "error": "Слишком длинная запись"}

    mime = (mime_type or "audio/webm").split(";")[0].strip()
    if mime not in (
        "audio/webm",
        "audio/wav",
        "audio/x-wav",
        "audio/mp4",
        "audio/m4a",
        "audio/mpeg",
        "audio/mp3",
    ):
        mime = "audio/webm"

    prompt = (
        "Распознай речь на русском или английском. Ответь только распознанным текстом, без пояснений, "
        "без markdown. Если слышно только шум — напиши одно слово: тишина."
    )

    body = {
        "contents": [
            {
                "role": "user",
                "parts": [
                    {"text": prompt},
                    {"inline_data": {"mime_type": mime, "data": base64.b64encode(raw).decode("ascii")}},
                ],
            }
        ],
        "generationConfig": {"temperature": 0.1, "maxOutputTokens": 512},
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
            r = requests.post(url, json=body, timeout=60, headers={"Content-Type": "application/json"})
            data = r.json()
            if r.status_code != 200:
                last_err = (data.get("error") or {}).get("message") or str(data)[:240]
                continue
            cands = data.get("candidates") or []
            if not cands:
                pf = data.get("promptFeedback") or {}
                last_err = str(pf.get("blockReason") or data.get("error") or "нет ответа модели")[:240]
                continue
            parts = (cands[0].get("content") or {}).get("parts") or []
            text = (parts[0].get("text") if parts else "").strip()
            if not text:
                fr = (cands[0].get("finishReason") or "")[:80]
                last_err = "Пустой ответ распознавания" + ((" · " + fr) if fr else "")
                continue
            return {"ok": True, "text": text}
        except Exception as e:
            last_err = str(e)[:220]
            continue

    return {"ok": False, "error": "Распознавание речи временно недоступно"}
