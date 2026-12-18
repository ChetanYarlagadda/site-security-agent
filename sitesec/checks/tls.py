"""TLS checks: is the certificate valid, and are retired versions refused?"""
from __future__ import annotations

import socket
import ssl
import time
import warnings
from urllib.parse import urlsplit

from ..models import Evidence, Finding, known
from ..scope import Target

TOOL = "tls"
EXPIRY_DAYS = 14


def _handshake(host: str, port: int, ctx: ssl.SSLContext) -> tuple[str, dict]:
    with socket.create_connection((host, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version() or "?", tls.getpeercert() or {}


def _accepts_old(host: str, port: int) -> str | None:
    """Offer only TLS 1.0/1.1. Return the version if the server agrees."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # only testing the version
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.set_ciphers("ALL:@SECLEVEL=0")  # our own library refuses old TLS otherwise
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
    try:
        return _handshake(host, port, ctx)[0]
    except ssl.SSLError as exc:
        if "NO_PROTOCOLS_AVAILABLE" in str(exc) or "NO_CIPHERS" in str(exc):
            raise RuntimeError("this computer can't offer old TLS, so it wasn't tested") from exc
        return None
    except (ConnectionResetError, ConnectionAbortedError):
        return None  # some servers just hang up


def run(target: Target) -> list[Finding]:
    host, port = target.host, urlsplit(target.url).port or 443

    def found(issue: str, detail: str) -> Finding:
        return known(issue, host, Evidence(tool=TOOL, rule=issue, url=target.url, detail=detail))

    try:
        _, cert = _handshake(host, port, ssl.create_default_context())
    except ssl.SSLCertVerificationError as exc:
        return [found("tls-cert-invalid", exc.verify_message)]
    out = []
    days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
    if days < EXPIRY_DAYS:
        out.append(found("tls-cert-expiring", f"expires {cert['notAfter']} ({days:.0f} days)"))
    if old := _accepts_old(host, port):
        out.append(found("tls-old-version", f"server agreed to {old}"))
    return out
