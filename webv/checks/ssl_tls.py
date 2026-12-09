"""SSL/TLS checks — ported from v1 unchanged (raw socket + ssl module)."""

from ..findings import Finding
import logging
import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

WEAK_CIPHERS = ["RC4", "DES", "3DES", "NULL", "EXPORT", "ANON"]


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

    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(10)
            s.connect((hostname, 443))
            cert = s.getpeercert()
            cipher = s.cipher()

            if any(w in cipher[0] for w in WEAK_CIPHERS):
                findings.append(Finding(
                    type="Weak TLS Cipher",
                    url=url,
                    site_wide=True,
                    cwe=327,
                    detail=f"Negotiated weak cipher suite: {cipher[0]}",
                    severity="High",
                    confidence="High",
                ))

            expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry - datetime.utcnow()).days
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

    except ssl.SSLCertVerificationError:
        findings.append(Finding(
            type="Invalid SSL Certificate",
            url=url,
            site_wide=True,
            cwe=295,
            detail="Certificate verification failed — may be self-signed or untrusted CA.",
            severity="High",
            confidence="High",
        ))
    except ssl.SSLError as e:
        findings.append(Finding(
            type="Invalid SSL Certificate",
            url=url,
            site_wide=True,
            cwe=295,
            detail=f"SSL handshake error: {e}",
            severity="Medium",
            confidence="Medium",
        ))
    except (socket.timeout, OSError) as e:
        logging.debug("SSL check connection failed for %s: %s", hostname, e)

    return findings
