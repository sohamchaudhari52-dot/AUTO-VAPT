from typing import List, Dict
import requests
import re
from config import DEFAULT_TIMEOUT
from modules.utils import utc_timestamp, normalize_url

COMMON_WEB_PATHS = [
    "robots.txt",
    "sitemap.xml",
    "admin/config.php",
    "backup.zip",
    ".git/config",
    "config.yml",
    "config.json",
]

def _fetch(url: str, timeout: int = DEFAULT_TIMEOUT) -> requests.Response:
    return requests.get(url, timeout=timeout, allow_redirects=False)

def run_web_security(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> List[Dict]:
    """Perform basic web‑application security checks.
    Checks for robots.txt, sitemap.xml, directory listing, and a few harmless backup/config paths.
    Returns a list of finding dictionaries.
    """
    findings = []
    base = normalize_url(base_url).rstrip('/')
    # robots.txt
    try:
        resp = _fetch(f"{base}/robots.txt", timeout=timeout)
        if resp.status_code == 200:
            findings.append({
                "id": "WEB-001",
                "title": "robots.txt accessible",
                "severity": "Informational",
                "description": "The robots.txt file is publicly accessible.",
                "evidence": resp.text[:200] + "..." if len(resp.text) > 200 else resp.text,
                "status": "PASS",
                "affected": f"{base}/robots.txt",
                "timestamp": utc_timestamp(),
            })
        else:
            findings.append({
                "id": "WEB-001",
                "title": "robots.txt not found",
                "severity": "Informational",
                "description": "No robots.txt file present.",
                "evidence": f"Status {resp.status_code}",
                "status": "PASS",
                "affected": f"{base}/robots.txt",
                "timestamp": utc_timestamp(),
            })
    except Exception as e:
        findings.append({
            "id": "WEB-001",
            "title": "robots.txt request error",
            "severity": "Low",
            "description": str(e),
            "evidence": "",
            "status": "FAIL",
            "affected": f"{base}/robots.txt",
            "timestamp": utc_timestamp(),
        })
    # sitemap.xml
    try:
        resp = _fetch(f"{base}/sitemap.xml", timeout=timeout)
        if resp.status_code == 200:
            findings.append({
                "id": "WEB-002",
                "title": "sitemap.xml accessible",
                "severity": "Informational",
                "description": "The sitemap.xml file is publicly accessible.",
                "evidence": resp.text[:200] + "..." if len(resp.text) > 200 else resp.text,
                "status": "PASS",
                "affected": f"{base}/sitemap.xml",
                "timestamp": utc_timestamp(),
            })
        else:
            findings.append({
                "id": "WEB-002",
                "title": "sitemap.xml not found",
                "severity": "Informational",
                "description": "No sitemap.xml file present.",
                "evidence": f"Status {resp.status_code}",
                "status": "PASS",
                "affected": f"{base}/sitemap.xml",
                "timestamp": utc_timestamp(),
            })
    except Exception as e:
        findings.append({
            "id": "WEB-002",
            "title": "sitemap.xml request error",
            "severity": "Low",
            "description": str(e),
            "evidence": "",
            "status": "FAIL",
            "affected": f"{base}/sitemap.xml",
            "timestamp": utc_timestamp(),
        })
    # Directory listing test (simple heuristic)
    try:
        resp = _fetch(f"{base}/", timeout=timeout)
        if resp.status_code == 200 and re.search(r"<title>Index of", resp.text, re.IGNORECASE):
            findings.append({
                "id": "WEB-003",
                "title": "Directory listing exposed",
                "severity": "Medium",
                "description": "The root path returns a directory index page.",
                "evidence": "Page title contains 'Index of'",
                "status": "FAIL",
                "affected": base + "/",
                "timestamp": utc_timestamp(),
            })
        else:
            findings.append({
                "id": "WEB-003",
                "title": "No directory listing at root",
                "severity": "Informational",
                "description": "Root path does not expose a directory index.",
                "evidence": f"Status {resp.status_code}",
                "status": "PASS",
                "affected": base + "/",
                "timestamp": utc_timestamp(),
            })
    except Exception as e:
        findings.append({
            "id": "WEB-003",
            "title": "Directory listing check error",
            "severity": "Low",
            "description": str(e),
            "evidence": "",
            "status": "FAIL",
            "affected": base + "/",
            "timestamp": utc_timestamp(),
        })
    # Harmless config/backup paths
    for path in COMMON_WEB_PATHS:
        try:
            resp = _fetch(f"{base}/{path}", timeout=timeout)
            if resp.status_code == 200:
                findings.append({
                    "id": f"WEB-004-{path.replace('/', '_')}",
                    "title": f"Potentially sensitive file {path} accessible",
                    "severity": "Low",
                    "description": f"GET {base}/{path} returned 200 – file may contain sensitive configuration.",
                    "evidence": resp.text[:200] + "..." if len(resp.text) > 200 else resp.text,
                    "status": "FAIL",
                    "affected": f"{base}/{path}",
                    "timestamp": utc_timestamp(),
                })
        except Exception:
            continue
    return findings
