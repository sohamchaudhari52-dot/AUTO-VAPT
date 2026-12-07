import os
from typing import List, Dict
import requests
from config import COMMON_PATHS_FILE, DEFAULT_TIMEOUT
from modules.utils import utc_timestamp, normalize_url

def _load_paths() -> List[str]:
    if not os.path.exists(COMMON_PATHS_FILE):
        return []
    with open(COMMON_PATHS_FILE, "r", encoding="utf-8") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]

def _is_login_page(content: str) -> bool:
    # Simple heuristic: look for <form> with password input
    return "type=\"password\"" in content.lower() or "type=\'password\'" in content.lower()

def run_login_detection(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> List[Dict]:
    """Check a list of common login/admin paths for public accessibility.
    Returns findings for each discovered page.
    """
    base = normalize_url(base_url).rstrip('/')
    paths = _load_paths()
    findings = []
    for path in paths:
        url = f"{base}/{path.lstrip('/')}"
        try:
            resp = requests.get(url, timeout=timeout, allow_redirects=False)
            status = resp.status_code
            is_login = _is_login_page(resp.text)
            if status == 200:
                title = f"Public page {path} accessible"
                severity = "Low" if is_login else "Informational"
                description = f"GET {url} returned 200. "
                if is_login:
                    description += "Page appears to contain a login form."
                else:
                    description += "No obvious login form detected."
                findings.append({
                    "id": f"LOGIN-{path.replace('/', '_')}",
                    "title": title,
                    "severity": severity,
                    "description": description,
                    "evidence": f"Status {status}, content length {len(resp.text)}",
                    "status": "PASS",
                    "affected": url,
                    "timestamp": utc_timestamp(),
                })
            elif status in (301, 302, 307, 308):
                findings.append({
                    "id": f"LOGIN-{path.replace('/', '_')}",
                    "title": f"Redirected login path {path}",
                    "severity": "Informational",
                    "description": f"GET {url} returned redirect {status} to {resp.headers.get('Location')}",
                    "evidence": f"Redirect location: {resp.headers.get('Location')}",
                    "status": "PASS",
                    "affected": url,
                    "timestamp": utc_timestamp(),
                })
        except Exception as e:
            # Network error – treat as not reachable
            findings.append({
                "id": f"LOGIN-{path.replace('/', '_')}",
                "title": f"Unable to reach {path}",
                "severity": "Low",
                "description": str(e),
                "evidence": "",
                "status": "FAIL",
                "affected": url,
                "timestamp": utc_timestamp(),
            })
    return findings
