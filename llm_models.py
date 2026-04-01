"""
Идентификаторы моделей для v1beta …:generateContent.
Подобраны по ListModels для актуального ключа (семейство 1.5 для этого API недоступно).
Порядок: сначала новее/стабильнее, при ошибке — следующая.
"""

from __future__ import annotations

import os
from typing import List

# Переопределение через .env: LLM_MODELS=gemini-2.5-flash,gemini-2.0-flash
_DEFAULT: List[str] = [
    "gemini-2.5-flash",
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite",
    "gemini-flash-latest",
]


def get_model_list() -> List[str]:
    raw = (os.environ.get("LLM_MODELS") or "").strip()
    if not raw:
        return list(_DEFAULT)
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    return parts if parts else list(_DEFAULT)
