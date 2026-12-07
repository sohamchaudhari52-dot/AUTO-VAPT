from typing import List, Dict
from modules.utils import utc_timestamp, get_header_ci

CORS_HEADERS = [
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Methods",
    "Access-Control-Allow-Credentials",
    "Access-Control-Expose-Headers",
    "Access-Control-Max-Age",
]

def _assess_cors(headers: Dict, affected: str = "") -> List[Dict]:
    findings = []
    for hdr in CORS_HEADERS:
        val = get_header_ci(headers, hdr)
        present = val is not None
        value = val if present else "Missing"
        severity = "Low" if present else "Medium"
        findings.append({
            "id": f"CORS-{hdr.replace('-', '')}",
            "title": f"CORS header {hdr} {'present' if present else 'missing'}",
            "severity": severity,
            "description": f"{hdr} is {'present' if present else 'not present'} in the response.",
            "evidence": value,
            "status": "PASS" if present else "FAIL",
            "affected": affected,
            "timestamp": utc_timestamp(),
        })
    return findings

def run_cors_check(recon_data: Dict) -> List[Dict]:
    """Analyze CORS related headers from the reconnaissance data.
    Returns a list of findings.
    """
    headers = recon_data.get("http_headers", {})
    affected = recon_data.get("final_url", "") or recon_data.get("http_url", "")
    return _assess_cors(headers, affected=affected)
