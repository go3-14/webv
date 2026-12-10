"""HTTPS usage and certificate checks (stdlib ssl only)."""

import logging
import socket
import ssl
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


def check_ssl(url: str) -> list:
    findings = []
    parsed = urlparse(url)
    hostname = parsed.hostname

    if parsed.scheme != "https":
        findings.append(Finding(
            type="No HTTPS",
            url=url,
            site_wide=True,
            cwe=319,
            detail="Site does not use HTTPS — all traffic is transmitted in plaintext.",
            severity="High",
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
