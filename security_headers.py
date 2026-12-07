from typing import List, Dict, Tuple
from modules.utils import utc_timestamp, get_header_ci

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
]

SEVERITY_MAP = {
    True: "PASS",
    False: "FAIL",
}

def _assess_header(headers: Dict, header_name: str) -> Tuple[bool, str]:
    value = get_header_ci(headers, header_name)
    if value:
        return True, value
    return False, "Missing"

def run_security_headers(recon_data: Dict) -> List[Dict]:
    """Analyse security‑related HTTP response headers.
    Expects ``recon_data`` containing ``http_headers``.
    Returns a list of finding dictionaries.
    """
    headers = recon_data.get("http_headers", {})
    findings = []
    for hdr in SECURITY_HEADERS:
        present, evidence = _assess_header(headers, hdr)
        findings.append({
            "id": f"HDR-{hdr.replace('-', '')}",
            "title": f"Header {hdr} {'present' if present else 'missing'}",
            "severity": "Low" if present else "Medium",
            "description": f"{'Found' if present else 'Header not found'}: {hdr}",
            "evidence": evidence,
            "status": SEVERITY_MAP[present],
            "affected": recon_data.get("final_url", ""),
            "timestamp": utc_timestamp(),
        })
    return findings
