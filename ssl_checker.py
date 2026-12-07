import ssl
import socket
import time
from urllib.parse import urlparse
from typing import List, Dict
import requests
from config import DEFAULT_TIMEOUT
from modules.utils import utc_timestamp, normalize_url


def _flatten_rdn(rdn_seq) -> Dict[str, str]:
    """Flatten peer certificate subject/issuer RDN tuple sequences."""
    result: Dict[str, str] = {}
    for rdn in rdn_seq or ():
        for item in rdn:
            if isinstance(item, tuple) and len(item) == 2:
                result[item[0]] = item[1]
    return result


def _get_ssl_details(host: str, timeout: int = DEFAULT_TIMEOUT) -> Dict:
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
            s.settimeout(timeout)
            s.connect((host, 443))
            cert = s.getpeercert()
            # Determine TLS version via ssl.SSLSocket.version() after handshake
            tls_version = s.version()
            return {
                "cert": cert,
                "tls_version": tls_version,
            }
    except Exception as e:
        return {"error": str(e)}

def run_ssl_check(target: str, timeout: int = DEFAULT_TIMEOUT) -> List[Dict]:
    """Perform SSL/TLS assessment for the target.
    Returns a list of findings.
    """
    parsed = urlparse(normalize_url(target, default_scheme="https"))
    host = parsed.hostname
    findings = []
    if not host:
        return findings
    # Check HTTPS availability via a HEAD request
    try:
        resp = requests.head(f"https://{host}", timeout=timeout, allow_redirects=False)
        https_available = resp.status_code < 400
    except Exception:
        https_available = False
        resp = None
    findings.append({
        "id": "SSL-001",
        "title": "HTTPS availability",
        "severity": "High" if not https_available else "Informational",
        "description": f"HTTPS {'reachable' if https_available else 'not reachable'} for {host}.",
        "evidence": f"Status code: {resp.status_code if resp else 'N/A'}",
        "status": "PASS" if https_available else "FAIL",
        "affected": host,
        "timestamp": utc_timestamp(),
    })
    # Retrieve TLS details
    details = _get_ssl_details(host, timeout=timeout)
    if "error" in details:
        findings.append({
            "id": "SSL-002",
            "title": "TLS handshake failed",
            "severity": "High",
            "description": f"Could not establish TLS connection to {host}: {details['error']}",
            "evidence": details['error'],
            "status": "FAIL",
            "affected": host,
            "timestamp": utc_timestamp(),
        })
        return findings
    cert = details.get("cert", {})
    tls_version = details.get("tls_version")
    # Certificate expiration
    notAfter = cert.get("notAfter")
    expired = False
    if notAfter:
        try:
            expired = ssl.cert_time_to_seconds(notAfter) < time.time()
        except Exception:
            expired = False
    findings.append({
        "id": "SSL-003",
        "title": "TLS version",
        "severity": "Low",
        "description": f"TLS version used: {tls_version}",
        "evidence": tls_version,
        "status": "PASS",
        "affected": host,
        "timestamp": utc_timestamp(),
    })
    findings.append({
        "id": "SSL-004",
        "title": "Certificate expiration",
        "severity": "High" if expired else ("Informational" if notAfter else "Medium"),
        "description": (
            f"Certificate expired on {notAfter}" if expired
            else (f"Certificate expires on {notAfter}" if notAfter else "No expiration info")
        ),
        "evidence": notAfter or "",
        "status": "FAIL" if (expired or not notAfter) else "PASS",
        "affected": host,
        "timestamp": utc_timestamp(),
    })
    # Self-signed detection
    subject = _flatten_rdn(cert.get("subject", []))
    issuer = _flatten_rdn(cert.get("issuer", []))
    self_signed = bool(subject) and subject == issuer
    findings.append({
        "id": "SSL-005",
        "title": "Self-signed certificate",
        "severity": "High" if self_signed else "Informational",
        "description": "Certificate is self-signed" if self_signed else "Certificate is signed by CA",
        "evidence": f"Subject: {subject}, Issuer: {issuer}",
        "status": "FAIL" if self_signed else "PASS",
        "affected": host,
        "timestamp": utc_timestamp(),
    })
    return findings
