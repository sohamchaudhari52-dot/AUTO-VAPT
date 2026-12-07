import re
from typing import List, Dict
from modules.utils import utc_timestamp, get_header_ci

def _analyze_cookie(cookie_str: str) -> Dict:
    attrs = {attr.lower().strip() for attr in cookie_str.split(';')[1:]}
    return {
        "secure": "secure" in attrs,
        "httponly": "httponly" in attrs,
        "samesite": any(a.startswith('samesite') for a in attrs),
    }

def run_cookie_analysis(recon_data: Dict) -> List[Dict]:
    """Inspect Set-Cookie headers for security attributes.
    Returns findings for each cookie.
    """
    headers = recon_data.get("http_headers", {})
    cookies = get_header_ci(headers, "Set-Cookie")
    findings = []
    if not cookies:
        return findings
    # If multiple Set-Cookie headers, requests joins them with commas; split safely
    cookie_parts = re.split(r',(?=[^\s]*?=)', cookies)
    for i, ck in enumerate(cookie_parts, start=1):
        attrs = _analyze_cookie(ck)
        missing = [k for k, v in attrs.items() if not v]
        severity = "Medium" if missing else "Informational"
        findings.append({
            "id": f"COOKIE-{i}",
            "title": "Cookie security attributes check",
            "severity": severity,
            "description": f"Cookie missing attributes: {', '.join(missing) if missing else 'None'}",
            "evidence": ck.strip(),
            "status": "PASS" if not missing else "FAIL",
            "affected": recon_data.get("final_url", ""),
            "timestamp": utc_timestamp(),
        })
    return findings
