import socket
import ssl
import json
from urllib.parse import urlparse
import requests
from typing import Tuple, List, Dict, Optional
from config import DEFAULT_TIMEOUT
from modules.utils import utc_timestamp, get_header_ci, normalize_url

def _resolve_ip(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return ""

def _get_http_info(url: str, timeout: int = DEFAULT_TIMEOUT) -> Tuple[Dict, str, Optional[int]]:
    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=False)
        headers = dict(resp.headers)
        return headers, resp.url, resp.status_code
    except Exception:
        return {}, "", None

def _get_tls_info(host: str, timeout: int = DEFAULT_TIMEOUT) -> Dict:
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
            s.settimeout(timeout)
            s.connect((host, 443))
            cert = s.getpeercert()
            return cert
    except Exception:
        return {}

def run_reconnaissance(target: str, timeout: int = DEFAULT_TIMEOUT) -> Tuple[Dict, List[Dict]]:
    """Perform basic reconnaissance.
    Returns a tuple (recon_data, findings).
    """
    parsed = urlparse(normalize_url(target))
    host = parsed.hostname
    scheme = parsed.scheme or "http"
    port_suffix = f":{parsed.port}" if parsed.port else ""
    ip = _resolve_ip(host) if host else ""
    http_url = f"{scheme}://{host}{port_suffix}" if host else target
    headers, final_url, status_code = _get_http_info(http_url, timeout=timeout)
    location = get_header_ci(headers, "Location") or ""
    tls_info = {}
    if host and (scheme == "https" or location.startswith("https")):
        tls_info = _get_tls_info(host, timeout=timeout)
    recon_data = {
        "target": target,
        "scheme": scheme,
        "host": host,
        "ip": ip,
        "http_url": http_url,
        "final_url": final_url,
        "status_code": status_code,
        "http_headers": headers,
        "tls_cert": tls_info,
    }
    findings = []
    # Example finding: DNS resolution
    if ip:
        findings.append({
            "id": "RECON-001",
            "title": "DNS resolution succeeded",
            "severity": "Informational",
            "description": f"Domain {host} resolved to {ip}.",
            "evidence": ip,
            "status": "PASS",
            "affected": host,
            "timestamp": utc_timestamp(),
        })
    else:
        findings.append({
            "id": "RECON-001",
            "title": "DNS resolution failed",
            "severity": "High",
            "description": f"Could not resolve {host}.",
            "evidence": "",
            "status": "FAIL",
            "affected": host or target,
            "timestamp": utc_timestamp(),
        })
    # HTTP/HTTPS availability
    if headers or status_code is not None:
        findings.append({
            "id": "RECON-002",
            "title": "HTTP response received",
            "severity": "Informational",
            "description": f"Received HTTP status code {status_code if status_code is not None else 'unknown'}.",
            "evidence": json.dumps(headers, indent=2),
            "status": "PASS",
            "affected": http_url,
            "timestamp": utc_timestamp(),
        })
    else:
        findings.append({
            "id": "RECON-002",
            "title": "No HTTP response",
            "severity": "High",
            "description": f"Could not reach {http_url}.",
            "evidence": "",
            "status": "FAIL",
            "affected": http_url,
            "timestamp": utc_timestamp(),
        })
    # TLS cert info
    if tls_info:
        findings.append({
            "id": "RECON-003",
            "title": "TLS certificate retrieved",
            "severity": "Informational",
            "description": f"Certificate subject: {tls_info.get('subject')}, expires {tls_info.get('notAfter')}.",
            "evidence": json.dumps(tls_info, indent=2),
            "status": "PASS",
            "affected": host,
            "timestamp": utc_timestamp(),
        })
    else:
        findings.append({
            "id": "RECON-003",
            "title": "No TLS certificate",
            "severity": "Low",
            "description": "Could not retrieve TLS certificate (non‑HTTPS or connection failed).",
            "evidence": "",
            "status": "PASS",
            "affected": host or target,
            "timestamp": utc_timestamp(),
        })
    return recon_data, findings
