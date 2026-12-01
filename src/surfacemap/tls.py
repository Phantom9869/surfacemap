"""Fetch and parse TLS certificate expiry, subject and SAN information.

No extra dependencies: the handshake uses the standard library ``ssl``
module, and the certificate is decoded with a small DER reader that only
understands the fields we report.
"""

from __future__ import annotations

import base64
import socket
import ssl
from datetime import datetime, timezone


def _short_tls_error(exc: Exception) -> str:
    text = str(exc)
    for marker in ("CERTIFICATE_VERIFY_FAILED", "hostname mismatch", "self-signed", "expired"):
        if marker.lower() in text.lower():
            return marker
    if "EOF" in text or "UNEXPECTED_EOF" in text:
        return "connection closed"
    return "TLS error"


def _read_len(buf: bytes, i: int) -> tuple[int, int]:
    if i >= len(buf):
        raise ValueError("truncated DER length")
    first = buf[i]
    i += 1
    if first < 0x80:
        return first, i
    nbytes = first & 0x7F
    if nbytes == 0 or i + nbytes > len(buf):
        raise ValueError("invalid DER length")
    return int.from_bytes(buf[i:i + nbytes], "big"), i + nbytes


def _tlv(buf: bytes, i: int) -> tuple[int, bytes, int]:
    if i >= len(buf):
        raise ValueError("truncated DER")
    tag = buf[i]
    length, j = _read_len(buf, i + 1)
    end = j + length
    if end > len(buf):
        raise ValueError("truncated DER value")
    return tag, buf[j:end], end


def _iter_seq(buf: bytes):
    i = 0
    while i < len(buf):
        tag, value, i = _tlv(buf, i)
        yield tag, value


def _unwrap_sequence(buf: bytes) -> bytes:
    tag, value, end = _tlv(buf, 0)
    if tag != 0x30:
        raise ValueError(f"expected SEQUENCE, got tag {tag:#x}")
    if end != len(buf):
        raise ValueError("trailing data after SEQUENCE")
    return value


def pem_to_der(pem: str) -> bytes:
    lines = [ln.strip() for ln in (pem or "").splitlines()
             if ln.strip() and not ln.startswith("-----")]
    if not lines:
        raise ValueError("empty PEM")
    return base64.b64decode("".join(lines))


def _parse_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii", errors="replace")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ, years 1950-2049
        if not text.endswith("Z") or len(text) < 13:
            raise ValueError(f"bad UTCTime: {text}")
        yy = int(text[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return datetime.strptime(f"{year}{text[2:12]}", "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    if tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
        digits = text.rstrip("Z")
        if "." in digits:
            digits = digits.split(".", 1)[0]
        if len(digits) < 14:
            raise ValueError(f"bad GeneralizedTime: {text}")
        return datetime.strptime(digits[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    raise ValueError(f"unsupported time tag {tag:#x}")


def _dir_string(tag: int, value: bytes) -> str:
    if tag == 0x1E:  # BMPString
        return value.decode("utf-16-be", errors="replace")
    return value.decode("utf-8", errors="replace")


def _name_cn(buf: bytes) -> str | None:
    """Return the last Common Name in an X.509 Name (SEQUENCE of RDNs)."""
    cn = None
    for tag, rdn in _iter_seq(buf):
        if tag != 0x31:  # SET
            continue
        for atag, av in _iter_seq(rdn):
            if atag != 0x30:
                continue
            parts = list(_iter_seq(av))
            if len(parts) < 2:
                continue
            oid = parts[0][1]
            vtag, vval = parts[1]
            if oid == b"\x55\x04\x03":  # 10.20.0.1 commonName
                text = _dir_string(vtag, vval).strip()
                if text:
                    cn = text
    return cn


def _parse_san(extensions_outer: bytes) -> list[str]:
    """Extract dNSName values from a subjectAltName extension block."""
    # [3] EXPLICIT Extensions; value is a SEQUENCE of Extension.
    body = extensions_outer
    if body and body[0] == 0x30:
        body = _unwrap_sequence(body)
    names: list[str] = []
    for tag, ext in _iter_seq(body):
        if tag != 0x30:
            continue
        parts = list(_iter_seq(ext))
        if len(parts) < 2:
            continue
        oid = parts[0][1]
        octet = parts[-1][1]  # extnValue OCTET STRING
        if oid != b"\x55\x1d\x11":  # 2.5.29.17 subjectAltName
            continue
        san_body = octet
        if san_body and san_body[0] == 0x30:
            san_body = _unwrap_sequence(san_body)
        for gtag, gval in _iter_seq(san_body):
            # dNSName [2] IA5String, context-specific primitive 0x82
            if gtag == 0x82:
                name = gval.decode("ascii", errors="replace").strip().lower().rstrip(".")
                if name and name not in names:
                    names.append(name)
    return names


def parse_der(der: bytes, *, now: datetime | None = None) -> dict:
    """Parse a DER-encoded X.509 certificate into a plain dictionary."""
    tbs_seq = _unwrap_sequence(der)
    tbs_tag, tbs, _ = _tlv(tbs_seq, 0)
    if tbs_tag != 0x30:
        raise ValueError("bad TBS certificate")
    fields = list(_iter_seq(tbs))
    start = 1 if fields and fields[0][0] == 0xA0 else 0  # skip optional version
    # serial, signature, issuer, validity, subject, spki, ... extensions
    if len(fields) - start < 5:
        raise ValueError("TBS certificate too short")
    issuer = _name_cn(fields[start + 2][1])
    not_before, not_after = _parse_validity(fields[start + 3][1])
    subject = _name_cn(fields[start + 4][1])
    sans: list[str] = []
    for tag, value in fields[start + 6:]:
        if tag == 0xA3:  # [3] EXPLICIT extensions
            sans = _parse_san(value)
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    expired = now >= not_after
    days_left = int((not_after - now).total_seconds() // 86400)
    return {
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days_left": days_left,
        "expired": expired,
        "expires_soon": (not expired) and days_left < 30,
        "san": sans,
    }


def _parse_validity(buf: bytes) -> tuple[datetime, datetime]:
    times = list(_iter_seq(buf))
    if len(times) < 2:
        raise ValueError("invalid validity")
    return _parse_time(*times[0]), _parse_time(*times[1])


def parse_pem(pem: str, *, now: datetime | None = None) -> dict:
    return parse_der(pem_to_der(pem), now=now)


def _open_tls(host: str, port: int, timeout: float) -> tuple[str, bool, str | None]:
    """Return ``(pem, verified, error)`` for the peer certificate."""
    verify_error = None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
        return ssl.DER_cert_to_PEM_cert(der), True, None
    except ssl.SSLCertVerificationError as exc:
        verify_error = _short_tls_error(exc)
    except (ssl.SSLError, OSError):
        # Fall through to an unverified handshake only for cert verify failures.
        # Connection errors should propagate; other SSL errors also try once more.
        if verify_error is None:
            # Non-verify SSL or OS error: try unverified only if a handshake
            # happened with a bad cert? For OSError (refused, timeout) raise.
            raise

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
    if not der:
        raise OSError("peer did not present a certificate")
    return ssl.DER_cert_to_PEM_cert(der), False, verify_error


def fetch_certificate(host: str, port: int = 443, timeout: float = 8.0,
                      opener=_open_tls, now: datetime | None = None) -> dict | None:
    """Handshake with ``host`` and return parsed certificate info, or a dict
    with only ``error`` if the connection failed."""
    try:
        pem, verified, error = opener(host, port, timeout)
    except OSError as exc:
        return {"error": type(exc).__name__}
    except ssl.SSLError as exc:
        return {"error": _short_tls_error(exc)}
    try:
        info = parse_pem(pem, now=now)
    except ValueError as exc:
        return {"error": f"unparseable certificate: {exc}", "verified": False}
    info["verified"] = verified
    if error:
        info["error"] = error
    return info
