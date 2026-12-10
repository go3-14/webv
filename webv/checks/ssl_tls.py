"""HTTPS usage and certificate checks (stdlib ssl only)."""

import ipaddress
import logging
import socket
import ssl
import warnings
from datetime import datetime, timezone
from urllib.parse import urlparse

from ..findings import Finding


def _connect(hostname: str, port: int, context: ssl.SSLContext, timeout: float = 10.0) -> ssl.SSLSocket:
    raw = socket.create_connection((hostname, port), timeout=timeout)
    try:
        return context.wrap_socket(raw, server_hostname=hostname)
    except Exception:
        raw.close()
        raise


def _is_local_host(hostname: str | None) -> bool:
    """localhost, *.localhost, loopback and private-range IPs: a dev or CI
    target where plain HTTP is expected, so it shouldn't fail --fail-on high."""
    if not hostname:
        return False
    host = hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def check_ssl(url: str) -> list:
    findings = []
    parsed = urlparse(url)
    hostname = parsed.hostname

    if parsed.scheme != "https":
        local = _is_local_host(hostname)
        findings.append(Finding(
            type="No HTTPS",
            url=url,
            site_wide=True,
            cwe=319,
            detail=("Target is a local/private address served over plain HTTP — fine for development, "
                    "but make sure the deployed site uses HTTPS." if local else
                    "Site does not use HTTPS — all traffic is transmitted in plaintext."),
            severity="Info" if local else "High",
            confidence="High",
        ))
        return findings

    port = parsed.port or 443
    try:
        with _connect(hostname, port, ssl.create_default_context()) as s:
            cert = s.getpeercert()
            expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
            if days_left < 30:
                sev = "High" if days_left < 7 else "Medium"
                findings.append(Finding(
                    type="SSL Certificate Expiring",
                    url=url,
                    site_wide=True,
                    cwe=298,
                    detail=f"Certificate expires in {days_left} day(s) on {cert['notAfter']}.",
                    severity=sev,
                    confidence="High",
                ))

    except ssl.SSLCertVerificationError as e:
        reason = getattr(e, "verify_message", "") or str(e)
        findings.append(Finding(
            type="Invalid SSL Certificate",
            url=url,
            site_wide=True,
            cwe=295,
            detail=f"Certificate verification failed: {reason} (self-signed, expired, wrong hostname or untrusted CA).",
            severity="High",
            confidence="High",
        ))
    except ssl.SSLError as e:
        findings.append(Finding(
            type="Invalid SSL Certificate",
            url=url,
            site_wide=True,
            cwe=295,
            detail=f"TLS handshake error: {e}",
            severity="Medium",
            confidence="Medium",
        ))
    except OSError as e:
        logging.debug("SSL check connection failed for %s:%s: %s", hostname, port, e)

    return findings


_LEGACY_PROTOCOLS = [("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1_1")]


def _accepts_protocol(hostname: str, port: int, version_name: str) -> bool | None:
    """True if the server completes a handshake pinned to this protocol version,
    False if it refuses, None if this client can't even try (local OpenSSL
    built without legacy TLS) or the connection failed for another reason."""
    version = getattr(ssl.TLSVersion, version_name, None)
    if version is None:
        return None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():  # pinning a deprecated version is the whole point here
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")  # let legacy suites through on our side
        except ssl.SSLError:
            pass
    except (ValueError, ssl.SSLError):
        return None
    try:
        with _connect(hostname, port, ctx, timeout=8.0):
            return True
    except ssl.SSLError as e:
        reason = (getattr(e, "reason", "") or str(e)).upper()
        if "NO_PROTOCOLS_AVAILABLE" in reason or ("UNSUPPORTED_PROTOCOL" in reason and "ALERT" not in reason):
            return None
        return False
    except OSError:
        return None


def check_tls_protocols(url: str) -> list:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return []
    port = parsed.port or 443
    accepted = []
    for label, attr in _LEGACY_PROTOCOLS:
        if _accepts_protocol(parsed.hostname, port, attr):
            accepted.append(label)
    if not accepted:
        return []
    return [Finding(
        type="Weak TLS Protocol",
        url=url,
        site_wide=True,
        cwe=327,
        detail=f"Server accepts deprecated {', '.join(accepted)} (disabled by all major browsers since 2020; "
               "vulnerable to downgrade attacks such as BEAST/POODLE-style issues).",
        severity="Medium",
        confidence="High",
    )]
