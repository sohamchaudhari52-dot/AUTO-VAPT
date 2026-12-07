import re
from typing import List, Dict
import requests
from config import DEFAULT_TIMEOUT
from modules.utils import utc_timestamp

VERSION_LEAK_PATTERNS = [
    r"Apache\/([\d.]+)",
    r"nginx\/([\d.]+)",
    r"Microsoft-IIS\/([\d.]+)",
    r"PHP\/([\d.]+)",
    r"Express\/([\d.]+)",
    r"Django\/([\d.]+)",
]

DEBUG_PATTERNS = [
    r"Traceback \(most recent call last\):",
    r"Exception:",
    r"<debug>",
    r"\.env",
    r"DEBUG = True",
]

def _search_patterns(text: str, patterns: List[str]) -> List[str]:
    matches = []
    for pat in patterns:
        for m in re.finditer(pat, text, re.IGNORECASE):
            matches.append(m.group(0))
    return matches

def run_information_disclosure(recon_data: Dict, timeout: int = DEFAULT_TIMEOUT) -> List[Dict]:
    """Fetch the target page and look for version disclosures, debug info, comments, and source maps.
    Returns a list of findings.
    """
    url = recon_data.get("final_url") or recon_data.get("http_url")
    if not url:
        return []
    findings = []
    try:
        resp = requests.get(url, timeout=timeout)
        content = resp.text
    except Exception as e:
        return []

    # Version leaks in headers
    server_hdr = resp.headers.get("Server", "")
    version_matches = _search_patterns(server_hdr, VERSION_LEAK_PATTERNS)
    if version_matches:
        findings.append({
            "id": "INFO-001",
            "title": "Server version disclosed in header",
            "severity": "Low",
            "description": f"Server header reveals version information: {', '.join(version_matches)}",
            "evidence": server_hdr,
            "status": "FAIL",
            "affected": url,
            "timestamp": utc_timestamp(),
        })
    else:
        findings.append({
            "id": "INFO-001",
            "title": "Server version not disclosed",
            "severity": "Informational",
            "description": "Server header does not contain version information.",
            "evidence": server_hdr,
            "status": "PASS",
            "affected": url,
            "timestamp": utc_timestamp(),
        })

    # Debug/info in HTML content
    debug_matches = _search_patterns(content, DEBUG_PATTERNS)
    if debug_matches:
        findings.append({
            "id": "INFO-002",
            "title": "Debug information exposed",
            "severity": "Medium",
            "description": "Potential debug or error information found in page content.",
            "evidence": " | ".join(set(debug_matches)),
            "status": "FAIL",
            "affected": url,
            "timestamp": utc_timestamp(),
        })
    else:
        findings.append({
            "id": "INFO-002",
            "title": "No debug information detected",
            "severity": "Informational",
            "description": "Page content does not appear to expose debug traces.",
            "evidence": "",
            "status": "PASS",
            "affected": url,
            "timestamp": utc_timestamp(),
        })

    # HTML comments that may contain sensitive info
    comments = re.findall(r"<!--(.*?)-->", content, re.DOTALL)
    sensitive_comments = [c.strip() for c in comments if len(c.strip()) > 0]
    if sensitive_comments:
        findings.append({
            "id": "INFO-003",
            "title": "HTML comments present",
            "severity": "Low",
            "description": "HTML comments found; may contain internal information.",
            "evidence": " | ".join(sensitive_comments[:3]),
            "status": "FAIL",
            "affected": url,
            "timestamp": utc_timestamp(),
        })
    else:
        findings.append({
            "id": "INFO-003",
            "title": "No HTML comments",
            "severity": "Informational",
            "description": "No HTML comments detected.",
            "evidence": "",
            "status": "PASS",
            "affected": url,
            "timestamp": utc_timestamp(),
        })

    # Source map exposure (.map files)
    if re.search(r"\.map", content, re.IGNORECASE):
        findings.append({
            "id": "INFO-004",
            "title": "Source map files referenced",
            "severity": "Low",
            "description": "References to .map files found, which may expose source code.",
            "evidence": "Detected .map reference",
            "status": "FAIL",
            "affected": url,
            "timestamp": utc_timestamp(),
        })
    else:
        findings.append({
            "id": "INFO-004",
            "title": "No source map references",
            "severity": "Informational",
            "description": "No .map references detected.",
            "evidence": "",
            "status": "PASS",
            "affected": url,
            "timestamp": utc_timestamp(),
        })

    return findings
