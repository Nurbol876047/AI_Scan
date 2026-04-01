"""
Scan AI: эвристика + ML (логистическая регрессия по признакам URL) + SSL + WHOIS.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, unquote

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

load_dotenv()

from brand_typosquat import check_typosquat
from features import (
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    entropy_string,
    extract_feature_vector,
    feature_dict,
)
from gemini_explain import explain_risk
from geo_lookup import lookup_host
from intel_ssl_whois import domain_age_whois, inspect_ssl
from ml_model import predict_phishing_proba
from page_probe import probe_page
from redirects_trace import trace_redirects
from risk_display import build_reasons_short, risk_band

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

TRUSTED_HINTS = ("google.com", "microsoft.com", "github.com", "wikipedia.org")

# Таймаут на блок сетевых проверок (сек), чтобы UI не «висел»
INTEL_DEADLINE_SEC = 12.0


def _is_ip_host(host: str) -> bool:
    return bool(host and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))


def _heuristic_score(parsed, raw: str, host: str) -> Tuple[int, List[Dict[str, Any]]]:
    path_q = unquote((parsed.path or "") + "?" + (parsed.query or "")).lower()
    score = 0
    factors: List[Dict[str, Any]] = []

    def add(points: int, code: str, text: str):
        nonlocal score
        score += points
        factors.append({"code": code, "text": text, "weight": points})

    if _is_ip_host(host):
        add(35, "ip_host", "В качестве хоста указан IP-адрес — часто признак обхода репутации домена")

    if "@" in raw.split("://", 1)[-1]:
        add(40, "at_symbol", "Символ @ в URL может скрывать реальный адрес назначения")

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            add(25, "tld", f"Подозрительный TLD ({tld})")
            break

    if (parsed.scheme or "").lower() == "http":
        add(
            38,
            "no_tls",
            "Ссылка открывается по HTTP (без HTTPS): соединение не защищено шифрованием TLS. "
            "Трафик между браузером и сайтом передаётся открытым текстом — пароли, куки и личные данные "
            "могут быть перехвачены в сети. Для безопасности ожидается HTTPS.",
        )

    if len(raw) > 120:
        add(10, "long_url", "Необычно длинная ссылка")

    label = host.split(".")[0] if host else ""
    if label.count("-") >= 2:
        add(20, "hyphens", "Много дефисов в поддомене/метке домена")

    if len(label) >= 14 and entropy_string(label) > 3.75:
        add(18, "domain_entropy", "Высокая энтропия имени домена — похоже на случайно сгенерированную строку")

    hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in path_q]
    if hits:
        add(min(15 + len(hits) * 5, 30), "keywords", f"Чувствительные слова в пути/query: {', '.join(hits[:5])}")

    if "xn--" in host:
        add(15, "punycode", "Punycode (xn--) — возможны homograph-атаки")

    if parsed.port and parsed.port not in (80, 443):
        add(10, "nonstd_port", f"Нестандартный порт {parsed.port}")

    for hint in TRUSTED_HINTS:
        if host == hint or host.endswith("." + hint):
            score = max(0, score - 20)
            factors.append(
                {
                    "code": "known_domain_hint",
                    "text": f"Домен похож на известный ({hint}) — снижение эвристики",
                    "weight": -20,
                }
            )
            break

    score = min(100, max(0, score))
    return score, factors


def analyze_url(raw: str) -> Dict[str, Any]:
    raw = (raw or "").strip()
    if not raw:
        return {"ok": False, "error": "Пустая ссылка"}

    if not re.match(r"^https?://", raw, re.I):
        raw = "http://" + raw

    try:
        parsed = urlparse(raw)
    except Exception:
        return {"ok": False, "error": "Некорректный формат URL"}

    host = (parsed.hostname or "").lower()
    if not host:
        return {"ok": False, "error": "Не удалось определить хост"}

    h_score, factors = _heuristic_score(parsed, raw, host)
    feat_vec = extract_feature_vector(parsed, raw)
    ml_p = predict_phishing_proba(feat_vec)
    ml_pct = round(ml_p * 100, 1)

    factors.append(
        {
            "code": "ml_model",
            "text": f"По признакам ссылки оценена вероятность фишинга ~{ml_pct}%",
            "weight": 0,
        }
    )

    ty: Dict[str, Any] = check_typosquat(host)
    intel_delta_ty = 0
    if ty.get("suspicious"):
        intel_delta_ty += 22
        factors.append(
            {
                "code": "brand_typosquat",
                "text": ty.get("summary") or "Подозрение на подделку домена известного бренда",
                "weight": 22,
            }
        )

    ssl_info: Dict[str, Any] = {"skipped": True, "reason": None}
    whois_info: Dict[str, Any] = {"skipped": True, "reason": None}

    ip = _is_ip_host(host)

    def do_ssl():
        return inspect_ssl(host, 443)

    def do_whois():
        return domain_age_whois(host)

    def do_redirects():
        return trace_redirects(raw, max_hops=8, timeout=5.0)

    def do_geo():
        return lookup_host(host)

    def do_page():
        return probe_page(raw)

    redirect_info: Dict[str, Any] = {"ok": False, "error": None}
    geo_info: Dict[str, Any] = {"skipped": True, "reason": None}
    page_result: Dict[str, Any] = {"ok": False, "error": None}

    if not ip:
        with ThreadPoolExecutor(max_workers=5) as ex:
            fut_ssl = ex.submit(do_ssl)
            fut_whois = ex.submit(do_whois)
            fut_redir = ex.submit(do_redirects)
            fut_geo = ex.submit(do_geo)
            fut_page = ex.submit(do_page)
            try:
                ssl_info = fut_ssl.result(timeout=INTEL_DEADLINE_SEC)
            except FuturesTimeout:
                ssl_info = {"ok": False, "error": "Таймаут проверки SSL", "has_tls": False}
            except Exception as e:
                ssl_info = {"ok": False, "error": str(e)[:200], "has_tls": False}

            try:
                whois_info = fut_whois.result(timeout=INTEL_DEADLINE_SEC)
            except FuturesTimeout:
                whois_info = {"ok": False, "error": "Таймаут WHOIS", "queried_domain": None}
            except Exception as e:
                whois_info = {"ok": False, "error": str(e)[:200], "queried_domain": None}

            try:
                redirect_info = fut_redir.result(timeout=INTEL_DEADLINE_SEC)
            except FuturesTimeout:
                redirect_info = {"ok": False, "error": "Таймаут трассировки редиректов", "chain": []}
            except Exception as e:
                redirect_info = {"ok": False, "error": str(e)[:200], "chain": []}

            try:
                geo_info = fut_geo.result(timeout=INTEL_DEADLINE_SEC)
            except FuturesTimeout:
                geo_info = {"ok": False, "error": "Таймаут геолокации", "ip": None}
            except Exception as e:
                geo_info = {"ok": False, "error": str(e)[:200], "ip": None}

            try:
                page_result = fut_page.result(timeout=16)
            except FuturesTimeout:
                page_result = {"ok": False, "error": "Таймаут загрузки страницы", "intel_delta": 0}
            except Exception as e:
                page_result = {"ok": False, "error": str(e)[:200], "intel_delta": 0}
    else:
        ssl_info = {"skipped": True, "reason": "Для IP-адреса SSL не проверяется (SNI/сертификат)"}
        whois_info = {"skipped": True, "reason": "Возраст по WHOIS для IP не запрашивается"}
        try:
            redirect_info = trace_redirects(raw, max_hops=8, timeout=5.0)
        except Exception as e:
            redirect_info = {"ok": False, "error": str(e)[:200], "chain": []}
        try:
            geo_info = lookup_host(host)
        except Exception as e:
            geo_info = {"ok": False, "error": str(e)[:200], "ip": host}
        try:
            page_result = probe_page(raw)
        except Exception as e:
            page_result = {"ok": False, "error": str(e)[:200]}

    intel_delta = intel_delta_ty
    # Дополнительный вес риска для явного http:// в URL (поверх эвристики)
    if (parsed.scheme or "").lower() == "http":
        intel_delta += 16

    if redirect_info.get("ok"):
        hops = int(redirect_info.get("hops") or 0)
        final_u = redirect_info.get("final_url") or ""
        cross = bool(redirect_info.get("cross_domain"))
        factors.append(
            {
                "code": "redirects_info",
                "text": f"HTTP-редиректы: переходов {hops}; финал: {final_u[:120]}{'…' if len(final_u) > 120 else ''}",
                "weight": 0,
            }
        )
        if cross:
            intel_delta += 14
            factors.append(
                {
                    "code": "redirects_cross",
                    "text": "Редирект ведёт на другой домен — типичный признак обхода фильтров",
                    "weight": 14,
                }
            )
        if hops >= 4:
            intel_delta += 10
            factors.append({"code": "redirects_many", "text": "Очень длинная цепочка редиректов", "weight": 10})
        elif hops >= 2:
            intel_delta += 6
            factors.append({"code": "redirects_many", "text": "Несколько редиректов подряд", "weight": 6})
        elif hops >= 1 and not cross:
            intel_delta += 3
            factors.append({"code": "redirects_hop", "text": "Обнаружены редиректы", "weight": 3})
    else:
        err_r = redirect_info.get("error")
        if err_r:
            factors.append({"code": "redirects_fail", "text": f"Трассировка редиректов: {err_r}", "weight": 0})

    if not ssl_info.get("skipped"):
        if ssl_info.get("ok") and ssl_info.get("has_tls"):
            summary_bits = ["TLS (443): сертификат получен"]
            if ssl_info.get("self_signed") is True:
                intel_delta += 18
                factors.append(
                    {
                        "code": "ssl_self_signed",
                        "text": "Сертификат похож на самоподписанный (issuer ≈ subject)",
                        "weight": 18,
                    }
                )
            if ssl_info.get("cert_expired") is True:
                intel_delta += 12
                factors.append({"code": "ssl_expired", "text": "Срок действия сертификата истёк", "weight": 12})
            if ssl_info.get("not_yet_valid") is True:
                intel_delta += 8
                factors.append({"code": "ssl_not_yet_valid", "text": "Сертификат ещё не действителен", "weight": 8})
            if ssl_info.get("self_signed") is not True and not ssl_info.get("cert_expired") and not ssl_info.get("not_yet_valid"):
                summary_bits.append("типичный выпуск (не самоподписанный по эвристике)")
            factors.append({"code": "ssl_summary", "text": "; ".join(summary_bits), "weight": 0})
        else:
            err = ssl_info.get("error") or "нет данных"
            factors.append(
                {
                    "code": "ssl_fail",
                    "text": f"Не удалось установить TLS к порту 443: {err}",
                    "weight": 10,
                }
            )
            intel_delta += 10

    if not whois_info.get("skipped"):
        if whois_info.get("ok") and whois_info.get("age_days") is not None:
            age = int(whois_info["age_days"])
            factors.append(
                {
                    "code": "whois_age",
                    "text": f"Домен {whois_info.get('queried_domain')}: возраст ~{age} дн. (создание {whois_info.get('creation_date')})",
                    "weight": 0,
                }
            )
            if age < 14:
                intel_delta += 16
                factors.append({"code": "whois_young", "text": "Очень молодой домен (< 14 дней) — частый признак фишинга", "weight": 16})
            elif age < 45:
                intel_delta += 8
                factors.append({"code": "whois_youngish", "text": "Молодой домен (< 45 дней)", "weight": 8})
            elif age > 365 * 6:
                intel_delta -= 2
                factors.append({"code": "whois_mature", "text": "Долгоживущий домен — небольшое снижение риска", "weight": -2})
        else:
            err = whois_info.get("error") or "нет данных"
            factors.append({"code": "whois_fail", "text": f"WHOIS: {err}", "weight": 0})

    geo_delta = 0
    if geo_info.get("ok"):
        flag = geo_info.get("flag_emoji") or "🌍"
        country = geo_info.get("country") or "—"
        cc = geo_info.get("country_code") or ""
        ip_s = geo_info.get("ip") or "—"
        factors.append(
            {
                "code": "geo_info",
                "text": f"IP сервера: {ip_s}. Страна: {flag} {country} ({cc}).",
                "weight": 0,
            }
        )
        if geo_info.get("suspicious"):
            geo_delta += 12
            factors.append(
                {
                    "code": "geo_suspicious",
                    "text": geo_info.get("suspicious_reason") or "Геолокация не сочетается с тематикой домена",
                    "weight": 12,
                }
            )
    else:
        err_g = geo_info.get("error")
        if err_g:
            factors.append({"code": "geo_fail", "text": f"Геолокация: {err_g}", "weight": 0})

    intel_delta += geo_delta

    page_rc = 0
    if page_result.get("ok"):
        page_rc = int(page_result.get("risk_component", 0) or 0)
        sigs = page_result.get("signals") or []
        if sigs:
            factors.append(
                {
                    "code": "page_html",
                    "text": "Анализ загруженной страницы: " + "; ".join(sigs[:10]),
                    "weight": 0,
                }
            )
    else:
        errp = page_result.get("error")
        if errp:
            factors.append({"code": "page_fail", "text": f"Страница не проанализирована: {errp}", "weight": 0})

    # Не даём отрицательному intel_delta (например, только WHOIS) «убить» оценку при наличии сигналов страницы
    intel_delta = max(intel_delta, -5)

    # ML по URL и оценка по HTML: берём максимум, чтобы фишинг с «пустым» LR не давал 0
    combined_ml = max(ml_p * 100, float(page_rc))
    # Итоговая оценка: эвристика + max(ML, страница) + поправки intel_delta
    raw_score = 0.22 * h_score + 0.50 * combined_ml + intel_delta
    # int(x+0.5) вместо round() — иначе 0.5 округляется до 0 в Python и Risk Score «залипает» на нуле
    combined = max(0, min(100, int(max(0.0, raw_score) + 0.5)))

    if combined < 20 and (page_rc >= 14 or ty.get("suspicious") or h_score >= 25):
        combined = max(combined, min(55, 18 + page_rc // 2 + h_score // 3))
    combined = min(100, max(0, int(combined)))

    rb = risk_band(combined)
    level = rb["band"]
    label_ru = rb["label_ru"]
    emoji = rb["emoji"]

    reasons_short = build_reasons_short(factors, ml_p, redirect_info)

    ssl_for_ai: Dict[str, Any] = {}
    if ssl_info.get("ok") and ssl_info.get("has_tls"):
        ssl_for_ai = {
            "subject_cn": ssl_info.get("subject_cn"),
            "issuer_cn": ssl_info.get("issuer_cn"),
            "san_dns": ssl_info.get("san_dns"),
            "valid_from_utc": ssl_info.get("valid_from_utc"),
            "valid_to_utc": ssl_info.get("valid_to_utc"),
            "serial_number": ssl_info.get("serial_number"),
            "signature_algorithm": ssl_info.get("signature_algorithm"),
            "self_signed": ssl_info.get("self_signed"),
            "issuer_rfc4514": ssl_info.get("issuer_rfc4514"),
        }

    whois_for_ai: Dict[str, Any] = {}
    if whois_info and not whois_info.get("skipped"):
        whois_for_ai = {
            "queried_domain": whois_info.get("queried_domain"),
            "ok": whois_info.get("ok"),
            "creation_date": whois_info.get("creation_date"),
            "age_days": whois_info.get("age_days"),
            "source": whois_info.get("source"),
            "error": whois_info.get("error"),
        }

    ai_payload = explain_risk(
        {
            "host": host,
            "url": raw,
            "url_uses_http_only": (parsed.scheme or "").lower() == "http",
            "risk_score": combined,
            "risk_label_ru": label_ru,
            "reasons_short": reasons_short,
            "typosquat": ty,
            "geo": geo_info,
            "ml_percent": ml_pct,
            "page_probe": page_result,
            "ssl_certificate": ssl_for_ai,
            "whois": whois_for_ai,
        }
    )

    ai_geo_aside: Optional[str] = None
    if geo_info and geo_info.get("ok") and geo_info.get("ip"):
        ai_geo_aside = (
            f"IP {geo_info['ip']} · {geo_info.get('flag_emoji') or ''} {geo_info.get('country') or ''}".strip()
        )

    return {
        "ok": True,
        "url": raw,
        "url_insecure_scheme": (parsed.scheme or "").lower() == "http",
        "host": host,
        "score": combined,
        "risk_score": combined,
        "heuristic_score": h_score,
        "risk_level": level,
        "risk_label_ru": label_ru,
        "risk_emoji": emoji,
        "reasons_short": reasons_short,
        "factors": factors,
        "ml": {
            "phishing_probability": round(ml_p, 4),
            "phishing_percent": ml_pct,
            "features": feature_dict(parsed, raw),
        },
        "ssl": ssl_info,
        "whois": whois_info,
        "redirects": redirect_info,
        "typosquat": ty,
        "geo": geo_info,
        "ai_explanation": {
            "text": ai_payload.get("text"),
            "geo_aside": ai_geo_aside,
        },
        "page_probe": page_result,
        "combined_ml": round(combined_ml, 2),
        "disclaimer": "Оценка риска: эвристика, анализ признаков ссылки и содержимого страницы; при необходимости — краткое объяснение.",
    }


@app.route("/")
def index():
    from gemini_explain import get_api_key

    return render_template("index.html", voice_server_stt=bool(get_api_key()))


@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    result = analyze_url(url)
    return jsonify(result)


@app.route("/api/transcribe", methods=["POST"])
def transcribe():
    """Аудио → серверное распознавание (нужен API-ключ в .env)."""
    from gemini_transcribe import transcribe_audio_base64

    data = request.get_json(silent=True) or {}
    return jsonify(
        transcribe_audio_base64(
            data.get("audio_base64") or "",
            data.get("mime_type") or "audio/webm",
        )
    )


@app.route("/api/voice_config")
def voice_config():
    """Флаг: доступно ли серверное распознавание речи."""
    from gemini_explain import get_api_key

    return jsonify({"server_voice": bool(get_api_key())})


@app.route("/api/guess_url", methods=["POST"])
def guess_url():
    """Подбор URL по свободной фразе (после голоса без домена)."""
    from guess_url_nl import guess_url_from_speech

    data = request.get_json(silent=True) or {}
    text = data.get("text") or ""
    return jsonify(guess_url_from_speech(text))


if __name__ == "__main__":
    HOST = "127.0.0.1"
    PORT = 5000
    base = f"http://{HOST}:{PORT}"
    print(f"\n  Scan AI — откройте в браузере:\n  {base}/\n")
    app.run(host=HOST, port=PORT, debug=True)
