"""
Проверка TLS-сертификата и возраста домена (WHOIS).
Сетевые вызовы с таймаутами; при ошибках возвращаются нейтральные структуры.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# WHOIS может быть медленным или заблокированным — короткий таймаут
WHOIS_TIMEOUT = 8.0
SSL_TIMEOUT = 6.0


def _parse_x509_der(cert_der: bytes) -> Dict[str, Any]:
    """Расширенные поля сертификата (cryptography)."""
    empty: Dict[str, Any] = {
        "subject_cn": None,
        "issuer_cn": None,
        "subject_rfc4514": None,
        "issuer_rfc4514": None,
        "san_dns": None,
        "valid_from_utc": None,
        "valid_to_utc": None,
        "serial_number": None,
        "signature_algorithm": None,
    }
    if not cert_der:
        return empty
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        from cryptography.x509.oid import NameOID
    except ImportError:
        return empty

    try:
        cert = x509.load_der_x509_certificate(cert_der, default_backend())
    except Exception:
        return empty

    def _cn(name: Any) -> Optional[str]:
        try:
            attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
            return str(attrs[0].value) if attrs else None
        except Exception:
            return None

    san_list: List[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for v in ext.value:
            val = getattr(v, "value", None)
            if val:
                san_list.append(str(val))
    except Exception:
        pass

    empty["subject_cn"] = _cn(cert.subject)
    empty["issuer_cn"] = _cn(cert.issuer)
    try:
        empty["subject_rfc4514"] = cert.subject.rfc4514_string()
        empty["issuer_rfc4514"] = cert.issuer.rfc4514_string()
    except Exception:
        pass
    empty["san_dns"] = san_list[:20] if san_list else None
    try:
        nb = cert.not_valid_before_utc
        na = cert.not_valid_after_utc
        empty["valid_from_utc"] = nb.isoformat() if nb else None
        empty["valid_to_utc"] = na.isoformat() if na else None
    except Exception:
        try:
            empty["valid_from_utc"] = cert.not_valid_before.isoformat()
            empty["valid_to_utc"] = cert.not_valid_after.isoformat()
        except Exception:
            pass
    try:
        empty["serial_number"] = str(cert.serial_number)
    except Exception:
        pass
    try:
        empty["signature_algorithm"] = cert.signature_algorithm_oid._name
    except Exception:
        pass
    return empty


def _normalize_cert_tuple(tup: Tuple) -> frozenset:
    flat: List[Tuple[str, str]] = []
    for item in tup or ():
        if isinstance(item, tuple):
            for pair in item:
                if isinstance(pair, (tuple, list)) and len(pair) >= 2:
                    flat.append((str(pair[0]), str(pair[1])))
    return frozenset(flat)


def inspect_ssl(hostname: str, port: int = 443) -> Dict[str, Any]:
    """
    Проверка наличия TLS и эвристика «самоподписанный» (issuer ≈ subject).
    """
    out: Dict[str, Any] = {
        "ok": False,
        "error": None,
        "has_tls": False,
        "self_signed": None,
        "cert_expired": None,
        "not_yet_valid": None,
        "issuer_summary": None,
        "subject_summary": None,
    }
    if not hostname or _is_ip(hostname):
        out["error"] = "Для SSL нужен доменный хост (не IP в этом режиме)"
        return out

    ctx = ssl.create_default_context()
    cert_der: Optional[bytes] = None
    try:
        with socket.create_connection((hostname, port), timeout=SSL_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                try:
                    cert_der = ssock.getpeercert(binary_form=True)
                except Exception:
                    cert_der = None
    except Exception as e:
        out["error"] = str(e)[:200]
        return out

    out["ok"] = True
    out["has_tls"] = True

    if cert_der:
        out.update(_parse_x509_der(cert_der))

    issuer = cert.get("issuer")
    subject = cert.get("subject")
    if issuer is not None and subject is not None:
        out["self_signed"] = _normalize_cert_tuple(issuer) == _normalize_cert_tuple(subject)
    else:
        out["self_signed"] = None

    def _fmt(tup: Optional[Tuple]) -> Optional[str]:
        if not tup:
            return None
        parts = []
        for item in tup:
            if isinstance(item, tuple):
                for a, b in item:
                    parts.append(f"{a}={b}")
        return ", ".join(parts[:6]) if parts else None

    out["issuer_summary"] = _fmt(issuer)
    out["subject_summary"] = _fmt(subject)

    now = datetime.now(timezone.utc)
    try:
        nba = cert.get("notBefore")
        naa = cert.get("notAfter")
        if nba:
            nb = ssl.cert_time_to_seconds(nba)
            out["not_yet_valid"] = now.timestamp() < nb
        if naa:
            na = ssl.cert_time_to_seconds(naa)
            out["cert_expired"] = now.timestamp() > na
    except Exception:
        out["cert_expired"] = None
        out["not_yet_valid"] = None

    return out


def _is_ip(host: str) -> bool:
    import re

    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))


def _registrable_domain(host: str) -> str:
    parts = host.lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def domain_age_whois(host: str) -> Dict[str, Any]:
    """Возраст домена: python-whois (несколько полей + текст) + RDAP fallback."""
    from whois_intel import get_domain_creation_best_effort

    out: Dict[str, Any] = {
        "ok": False,
        "error": None,
        "queried_domain": None,
        "creation_date": None,
        "age_days": None,
        "source": None,
    }
    if not host:
        out["error"] = "Пустой хост"
        return out

    domain = _registrable_domain(host)
    out["queried_domain"] = domain

    dt, err, source = get_domain_creation_best_effort(domain)
    out["source"] = source
    if dt is None:
        out["error"] = err or "Дата регистрации не найдена"
        return out

    out["ok"] = True
    out["creation_date"] = dt.strftime("%Y-%m-%d")
    age = (datetime.now(timezone.utc) - dt).days
    out["age_days"] = max(0, int(age))
    return out
