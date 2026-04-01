"""Risk Score: уровни, эмодзи-индикатор и краткие «причины» для UI."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# Код фактора → короткая строка для блока «Причины»
REASON_SHORT: Dict[str, str] = {
    "ip_host": "IP вместо доменного имени",
    "at_symbol": "Символ @ в ссылке (обход отображения хоста)",
    "tld": "Подозрительный домен (TLD)",
    "no_tls": "HTTP без шифрования: соединение небезопасно, данные передаются открыто",
    "long_url": "Аномально длинная ссылка",
    "hyphens": "Много дефисов в домене",
    "keywords": "Чувствительные слова в пути (логин, банк и т.д.)",
    "punycode": "Punycode в домене (homograph)",
    "nonstd_port": "Нестандартный порт",
    "ssl_self_signed": "Подозрительный TLS-сертификат (самоподписанный)",
    "ssl_expired": "Просроченный сертификат",
    "ssl_not_yet_valid": "Сертификат ещё не действителен",
    "ssl_fail": "Проблемы с TLS на порту 443",
    "whois_young": "Короткий срок регистрации домена",
    "whois_youngish": "Недавно зарегистрированный домен",
    "whois_mature": "Долгоживущий домен (снижает риск)",
    "redirects_many": "Длинная цепочка редиректов",
    "redirects_cross": "Редирект на другой домен",
    "redirects_hop": "Обнаружены HTTP-редиректы",
    "ml_high": "По признакам ссылки — высокая вероятность фишинга",
    "ml_elevated": "Повышенная вероятность фишинга по признакам ссылки",
    "brand_typosquat": "Домен похож на известный бренд (возможная подделка)",
    "geo_suspicious": "Подозрительное сочетание тематики сайта и страны сервера",
    "page_html": "Подозрительная разметка страницы (формы, редиректы, текст)",
}


def risk_band(score: int) -> Dict[str, str]:
    """Уровень для визуала: критический / высокий / … + эмодзи."""
    if score >= 85:
        return {"band": "critical", "label_ru": "Критический риск", "emoji": "🔴"}
    if score >= 70:
        return {"band": "high", "label_ru": "Высокий риск", "emoji": "🔴"}
    if score >= 40:
        return {"band": "medium", "label_ru": "Средний риск", "emoji": "🟠"}
    if score >= 15:
        return {"band": "low", "label_ru": "Низкий риск", "emoji": "🟡"}
    return {"band": "minimal", "label_ru": "Минимальный риск", "emoji": "🟢"}


def build_reasons_short(
    factors: List[Dict[str, Any]],
    ml_phishing_prob: float,
    redirect_meta: Optional[Dict[str, Any]] = None,
) -> List[str]:
    seen: set = set()
    out: List[str] = []

    def push(code: str, text: Optional[str] = None):
        if code in seen:
            return
        label = text or REASON_SHORT.get(code)
        if not label:
            return
        seen.add(code)
        out.append(label)

    for f in factors:
        code = f.get("code") or ""
        w = f.get("weight") or 0
        if code in (
            "known_domain_hint",
            "ssl_summary",
            "whois_age",
            "whois_fail",
            "redirects_info",
            "redirects_fail",
            "geo_info",
            "geo_fail",
            "page_fail",
        ):
            continue
        if code == "ml_model":
            continue
        if w < 0 and code != "whois_mature":
            continue
        if w == 0 and code not in REASON_SHORT:
            continue
        push(code)

    p = ml_phishing_prob
    if p >= 0.75:
        push("ml_high", REASON_SHORT["ml_high"])
    elif p >= 0.45:
        push("ml_elevated", REASON_SHORT["ml_elevated"])

    if redirect_meta and redirect_meta.get("ok"):
        hops = int(redirect_meta.get("hops") or 0)
        if hops < 1:
            pass
        elif redirect_meta.get("cross_domain"):
            push("redirects_cross", REASON_SHORT["redirects_cross"])
        elif hops >= 3:
            push("redirects_many", REASON_SHORT["redirects_many"])
        else:
            push("redirects_hop", REASON_SHORT["redirects_hop"])

    return out[:12]
