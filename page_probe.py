"""
Загрузка HTML по URL и лёгкий разбор структуры (формы логина, пароль, ключевые слова).
Ограничение размера и таймаут — для безопасности и скорости.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

MAX_BYTES = 450_000
TIMEOUT = 12.0
UA = "ScanAI/1.1 (+URL safety check)"

HTML_PHISH_PATTERNS = (
    r'type\s*=\s*["\']password["\']',
    r'name\s*=\s*["\']password["\']',
    r'input[^>]+autocomplete\s*=\s*["\']current-password["\']',
    r'<form[^>]+(login|signin|verify|auth)',
    r'(sign\s*in|log\s*in|verify\s*your\s*account|confirm\s*your\s*identity)',
    r'(suspended|locked|unusual\s+activity|security\s+alert)',
    r'window\.location\s*=',
    r'meta[^>]+http-equiv\s*=\s*["\']refresh["\']',
)


def probe_page(url: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "error": None,
        "final_url": None,
        "status_code": None,
        "bytes_fetched": 0,
        "title": None,
        "signals": [],
        "intel_delta": 0,
        "risk_component": 0,
    }
    try:
        r = requests.get(
            url,
            timeout=TIMEOUT,
            verify=False,
            allow_redirects=True,
            headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"},
            stream=True,
        )
    except Exception as e:
        out["error"] = str(e)[:220]
        return out

    out["status_code"] = r.status_code
    out["final_url"] = r.url

    chunks: List[bytes] = []
    total = 0
    try:
        for chunk in r.iter_content(16384):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= MAX_BYTES:
                break
    except Exception as e:
        out["error"] = str(e)[:200]
        return out

    out["bytes_fetched"] = total
    raw = b"".join(chunks)
    if not raw:
        out["error"] = "Пустой ответ"
        return out

    try:
        html = raw.decode("utf-8", errors="ignore")
    except Exception:
        html = raw.decode("latin-1", errors="ignore")

    html_lower = html.lower()
    t = re.search(r"<title[^>]*>([^<]{0,200})</title>", html, re.I)
    if t:
        out["title"] = t.group(1).strip()[:200]

    delta = 0
    sigs: List[str] = []

    if re.search(HTML_PHISH_PATTERNS[0], html_lower) or re.search(HTML_PHISH_PATTERNS[1], html_lower):
        delta += 12
        sigs.append("поле ввода пароля в HTML")

    if re.search(HTML_PHISH_PATTERNS[2], html_lower):
        delta += 6
        sigs.append("autocomplete для пароля")

    if re.search(HTML_PHISH_PATTERNS[3], html_lower):
        delta += 8
        sigs.append("форма с признаками логина")

    if re.search(HTML_PHISH_PATTERNS[4], html_lower):
        delta += 12
        sigs.append("тексты типа sign in / verify account")

    if re.search(HTML_PHISH_PATTERNS[5], html_lower):
        delta += 10
        sigs.append("тексты про блокировку/безопасность аккаунта")

    if re.search(HTML_PHISH_PATTERNS[6], html_lower):
        delta += 12
        sigs.append("редирект через JavaScript")

    if re.search(HTML_PHISH_PATTERNS[7], html_lower):
        delta += 10
        sigs.append("meta refresh (редирект в разметке)")

    if len(html) < 800 and out.get("status_code", 200) < 400:
        delta += 6
        sigs.append("очень короткая HTML-страница")

    if urlparse(url).netloc and urlparse(r.url).netloc:
        if urlparse(url).netloc.lower() != urlparse(r.url).netloc.lower():
            delta += 8
            sigs.append("редирект на другой хост при загрузке страницы")

    delta = min(35, delta)
    out["ok"] = True
    out["signals"] = sigs[:12]
    out["intel_delta"] = delta
    out["risk_component"] = min(35, int(round(delta * 0.9)))
    return out
