from typing import List, Dict, Tuple

# Primary security objectives checklist (10 items)
CHECKLIST = [
    {"id": "OBJ-001", "category": "Authentication", "title": "Strong authentication mechanisms are enforced and no default credentials exist"},
    {"id": "OBJ-002", "category": "Access Control", "title": "Proper authorization checks protect resources and prevent privilege escalation"},
    {"id": "OBJ-003", "category": "Input Validation", "title": "All inputs are validated, sanitized, and encoded to prevent injection attacks"},
    {"id": "OBJ-004", "category": "OWASP Top 10", "title": "Coverage of all OWASP Top 10 risks (A01‑A10) through applicable checks"},
    {"id": "OBJ-005", "category": "API Security", "title": "API endpoints enforce authentication, authorization and input validation"},
    {"id": "OBJ-006", "category": "Configuration Hardening", "title": "Secure configuration settings are applied (e.g., secure headers, TLS ciphers, HTTP methods)"},
    {"id": "OBJ-007", "category": "Secret Management", "title": "No hard‑coded secrets; secrets are stored securely and not disclosed"},
    {"id": "OBJ-008", "category": "Dependency Management", "title": "Third‑party libraries are up‑to‑date and free of known vulnerabilities"},
    {"id": "OBJ-009", "category": "Logging & Monitoring", "title": "Security‑relevant events are logged and logs are protected from disclosure"},
    {"id": "OBJ-010", "category": "Scope Definition", "title": "Assessment scope is clearly defined, limited to authorized assets only"},
]

# Map each checklist objective to finding ID prefixes produced by scan modules
OBJECTIVE_PREFIXES: Dict[str, Tuple[str, ...]] = {
    "OBJ-001": ("LOGIN-", "COOKIE-"),
    "OBJ-002": ("CORS-", "WEB-003", "WEB-004"),
    "OBJ-004": ("HDR-", "SSL-", "COOKIE-", "CORS-", "INFO-", "WEB-", "LOGIN-"),
    "OBJ-006": ("HDR-", "SSL-", "PORT-", "WEB-", "CORS-", "INFO-", "NMAP-"),
    "OBJ-007": ("INFO-", "WEB-004"),
    "OBJ-008": ("CVE-",),
    "OBJ-010": ("RECON-",),
}

# Mapping of finding severity to checklist status
SEVERITY_TO_STATUS = {
    "Critical": "FAIL",
    "High": "FAIL",
    "Medium": "WARNING",
    "Low": "WARNING",
    "Informational": "PASS",
}

def _determine_status(findings: List[Dict], obj_id: str) -> str:
    """Determine checklist status based on related findings.
    Propagates the worst status derived from failed findings for the objective.
    """
    prefixes = OBJECTIVE_PREFIXES.get(obj_id, ())
    if not prefixes:
        return "WARNING"
    related = [f for f in findings if f.get("id", "").startswith(prefixes)]
    if not related:
        return "WARNING"
    worst = "PASS"
    for f in related:
        if str(f.get("status", "")).upper() == "FAIL":
            mapped = SEVERITY_TO_STATUS.get(f.get("severity", ""), "FAIL")
            if mapped == "FAIL":
                return "FAIL"
            if mapped == "WARNING":
                worst = "WARNING"
    return worst

def generate_checklist(findings: List[Dict]) -> List[Dict]:
    """Generate the 10‑item checklist based on scan findings."""
    items = []
    for obj in CHECKLIST:
        status = _determine_status(findings, obj["id"])
        items.append({
            "id": obj["id"],
            "category": obj["category"],
            "title": obj["title"],
            "status": status,
        })
    return items
