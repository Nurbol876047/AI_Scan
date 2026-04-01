"""Трассировка HTTP-редиректов (короткий таймаут, ограничение переходов)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


def trace_redirects(url: str, max_hops: int = 8, timeout: float = 5.0) -> Dict[str, Any]:
    """
    Возвращает цепочку URL и признак смены домена между первым и финальным hop.
    """
    out: Dict[str, Any] = {
        "ok": False,
        "hops": 0,
        "chain": [],
        "final_url": None,
        "start_host": None,
        "final_host": None,
        "cross_domain": False,
        "error": None,
    }
    try:
        import requests
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except ImportError:
        out["error"] = "Установите пакет requests"
        return out

    try:
        # verify=False — чтобы увидеть цепочку до проблемных сертификатов (исслед. режим)
        r = requests.get(
            url,
            allow_redirects=True,
            timeout=timeout,
            verify=False,
            headers={"User-Agent": "ScanAI/1.0 (+redirect trace)"},
        )
    except Exception as e:
        out["error"] = str(e)[:240]
        return out

    chain: List[Dict[str, Any]] = []
    for resp in r.history:
        chain.append({"url": resp.url, "status_code": resp.status_code})
    chain.append({"url": r.url, "status_code": r.status_code})

    out["ok"] = True
    out["chain"] = chain
    out["hops"] = max(0, len(chain) - 1)
    out["final_url"] = r.url

    try:
        start = urlparse(url).hostname or ""
        final = urlparse(r.url).hostname or ""
        out["start_host"] = start.lower()
        out["final_host"] = final.lower()
        out["cross_domain"] = bool(start and final and start.lower() != final.lower())
    except Exception:
        pass

    if len(chain) > max_hops + 1:
        out["error"] = f"Слишком длинная цепочка (>{max_hops} редиректов по ответу)"
    return out
