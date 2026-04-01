"""
Подделка брендов: Levenshtein по домену, проверка меток, подстроки, нормализация 0/O, 1/l.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

# Полные легитимные домены брендов (точное совпадение registrable = не подделка)
TOP_BRANDS: List[str] = [
    "paypal.com",
    "facebook.com",
    "fb.com",
    "google.com",
    "gmail.com",
    "youtube.com",
    "microsoft.com",
    "live.com",
    "outlook.com",
    "amazon.com",
    "amazon.co.uk",
    "amazon.de",
    "apple.com",
    "icloud.com",
    "instagram.com",
    "netflix.com",
    "whatsapp.com",
    "vk.com",
    "twitter.com",
    "x.com",
    "yahoo.com",
    "linkedin.com",
    "ebay.com",
    "sberbank.ru",
    "tinkoff.ru",
    "tcsbank.ru",
    "alfabank.ru",
    "vtb.ru",
    "raiffeisen.ru",
    "gazprombank.ru",
    "kaspi.kz",
    "halykbank.kz",
    "nalog.ru",
    "gosuslugi.ru",
    "github.com",
    "tiktok.com",
    "ok.ru",
    "mail.ru",
    "yandex.ru",
    "yandex.com",
    "rambler.ru",
]

# Имена брендов без TLD — для поиска в метках поддомена (paypal-secure, faceb00k)
BRAND_LABELS: List[str] = [
    "paypal",
    "facebook",
    "google",
    "microsoft",
    "amazon",
    "apple",
    "instagram",
    "netflix",
    "whatsapp",
    "sberbank",
    "tinkoff",
    "alfabank",
    "vtb",
    "gosuslugi",
    "nalog",
    "kaspi",
    "halyk",
    "linkedin",
    "youtube",
    "tiktok",
    "yandex",
]

LEGIT_FULL: Set[str] = {b.lower() for b in TOP_BRANDS}


def _registrable_domain(host: str) -> str:
    h = (host or "").lower().strip(".")
    if h.startswith("www."):
        h = h[4:]
    parts = h.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def _norm_homoglyph(s: str) -> str:
    """Грубая нормализация для paypa1 / faceb00k."""
    s = s.lower()
    table = str.maketrans({"0": "o", "1": "l", "5": "s", "3": "e"})
    return s.translate(table)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    m, n = len(a), len(b)
    if m == 0:
        return n
    if n == 0:
        return m
    prev = list(range(n + 1))
    for i in range(1, m + 1):
        cur = [0] * (n + 1)
        cur[0] = i
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[n]


def check_typosquat(host: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": True,
        "suspicious": False,
        "registered_domain": None,
        "similar_to": None,
        "distance": None,
        "reason": None,
        "summary": None,
    }
    if not host:
        return out

    reg = _registrable_domain(host)
    out["registered_domain"] = reg

    if reg in LEGIT_FULL:
        return out

    # Homoglyph: paypa1.com → после нормализации как paypal.com, но строки разные
    for brand in TOP_BRANDS:
        if _norm_homoglyph(reg) == _norm_homoglyph(brand) and reg != brand:
            out["suspicious"] = True
            out["similar_to"] = brand
            out["distance"] = 0
            out["reason"] = "homoglyph_domain"
            out["summary"] = (
                f"Домен визуально как «{brand}», но символы отличаются (подмена 0/O, 1/l и т.п.) — типичный трюк фишинга."
            )
            return out

    h = (host or "").lower().strip(".")
    if h.startswith("www."):
        h = h[4:]

    # 1) Полный домен vs бренд: Levenshtein (в т.ч. после нормализации 0/o)
    reg_n = _norm_homoglyph(reg)
    best: Optional[Tuple[int, str]] = None
    for brand in TOP_BRANDS:
        if reg == brand:
            return out
        d = min(
            _levenshtein(reg, brand),
            _levenshtein(reg_n, _norm_homoglyph(brand)),
        )
        if best is None or d < best[0]:
            best = (d, brand)

    if best:
        dist, closest = best
        max_len = max(len(reg), len(closest))
        thr = 3 if max_len >= 12 else 2
        if 1 <= dist <= thr:
            out["suspicious"] = True
            out["similar_to"] = closest
            out["distance"] = dist
            out["reason"] = "levenshtein_domain"
            out["summary"] = (
                f"Домен похож на «{closest}» (расстояние Левенштейна {dist}; с учётом подмены 0/1)."
            )
            return out

    # 2) Метки: paypal-secure-login, microsoft-verify — префикс бренда + дефис (не microsoftonline)
    labels = h.split(".")
    for label in labels:
        if label in ("www", "com", "ru", "net", "org", "io", "kz", "de", "uk", "co"):
            continue
        label_n = _norm_homoglyph(label)
        for bk in BRAND_LABELS:
            if len(bk) < 4:
                continue
            if bk == label or bk == label_n:
                continue
            if label.startswith(bk + "-") or label.startswith(bk + "_"):
                out["suspicious"] = True
                out["similar_to"] = bk + " (официальный домен другой)"
                out["distance"] = None
                out["reason"] = "brand_prefix_label"
                out["summary"] = (
                    f"Метка «{label}» начинается с имени бренда «{bk}», но регистрируемый домен «{reg}» не совпадает с официальным."
                )
                return out
            d = min(_levenshtein(label, bk), _levenshtein(label_n, bk))
            if 1 <= d <= 2 and len(bk) >= 5 and len(label) <= len(bk) + 8:
                out["suspicious"] = True
                out["similar_to"] = bk + ".com"
                out["distance"] = d
                out["reason"] = "levenshtein_label"
                out["summary"] = (
                    f"Метка «{label}» похожа на бренд «{bk}» (опечатка или подмена символов)."
                )
                return out

    return out
