# modules/attack_mapping.py
from typing import List, Dict
from modules.utils import utc_timestamp

# Extended ATTACK_TACTICS covering OWASP Top 10 plus earlier mappings
ATTACK_TACTICS = {
    # Existing generic mappings
    "open_port": "Port scanning → brute‑force login / service exploitation",
    "missing_hsts": "Man‑in‑the‑middle (MITM) on HTTP → HTTPS downgrade",
    "weak_cors": "Cross‑origin data exfiltration",
    "exposed_login": "Credential stuffing / password guessing (if authorized)",
    "self_signed_cert": "MITM with forged certificate",
    "info_disclosure": "Targeted vulnerability research (version‑specific exploits)",
    "dangerous_cookie": "Session hijacking via cookie theft",
    # OWASP Top 10 mappings
    "injection": "Injection attacks (SQLi, NoSQL, OS command) via unsanitized user input",
    "broken_auth": "Broken authentication – brute‑force, credential reuse, session fixation",
    "sensitive_data": "Sensitive data exposure – lack of encryption or insecure storage",
    "xxe": "XML External Entity (XXE) attacks via XML parser configuration",
    "broken_access": "Broken access control – privilege escalation, insecure direct object references",
    "misconfiguration": "Security misconfiguration – default credentials, open admin panels",
    "xss": "Cross‑Site Scripting – reflected or stored XSS via unsanitized output",
    "insecure_deserialization": "Insecure deserialization – object injection leading to RCE",
    "using_components": "Using components with known vulnerabilities – outdated libraries",
    "insufficient_logging": "Insufficient logging & monitoring – no alerts on suspicious activity",
}

def run_attack_mapping(findings: List[Dict]) -> List[Dict]:
    """Translate findings into probable attack techniques.
    Returns a list of dicts with keys: id, technique, description, severity, evidence,
    affected, timestamp.
    """
    tactics = []
    for f in findings:
        fid = f.get("id", "")
        technique = None
        # Direct mapping based on ID prefixes or titles
        if fid.startswith("PORT-"):
            technique = ATTACK_TACTICS["open_port"]
        elif "HSTS" in f.get("title", "") and f.get("status") == "FAIL":
            technique = ATTACK_TACTICS["missing_hsts"]
        elif "CORS" in f.get("title", "") and f.get("status") == "FAIL":
            technique = ATTACK_TACTICS["weak_cors"]
        elif "login" in f.get("title", "").lower() and f.get("status") == "PASS":
            technique = ATTACK_TACTICS["exposed_login"]
        elif "self‑signed" in f.get("title", "").lower() or "self-signed" in f.get("title", "").lower():
            technique = ATTACK_TACTICS["self_signed_cert"]
        elif "disclosure" in f.get("title", "").lower():
            technique = ATTACK_TACTICS["info_disclosure"]
        elif "Cookie" in f.get("title", "") and f.get("status") == "FAIL":
            technique = ATTACK_TACTICS["dangerous_cookie"]
        # OWASP specific heuristics – look for keywords in title/description
        elif any(k in f.get("title", "").lower() for k in ["sql", "nosql", "command injection"]):
            technique = ATTACK_TACTICS["injection"]
        elif any(k in f.get("title", "").lower() for k in ["auth", "authentication", "session"]):
            technique = ATTACK_TACTICS["broken_auth"]
        elif any(k in f.get("title", "").lower() for k in ["encryption", "plain", "expose", "ssl"]):
            technique = ATTACK_TACTICS["sensitive_data"]
        elif "xxe" in f.get("title", "").lower():
            technique = ATTACK_TACTICS["xxe"]
        elif any(k in f.get("title", "").lower() for k in ["access", "authorization", "privilege"]):
            technique = ATTACK_TACTICS["broken_access"]
        elif any(k in f.get("title", "").lower() for k in ["misconfig", "default credential", "open admin"]):
            technique = ATTACK_TACTICS["misconfiguration"]
        elif any(k in f.get("title", "").lower() for k in ["xss", "cross site scripting"]):
            technique = ATTACK_TACTICS["xss"]
        elif any(k in f.get("title", "").lower() for k in ["deserialize", "deserialization"]):
            technique = ATTACK_TACTICS["insecure_deserialization"]
        elif any(k in f.get("title", "").lower() for k in ["component", "library", "dependency"]):
            technique = ATTACK_TACTICS["using_components"]
        elif any(k in f.get("title", "").lower() for k in ["log", "monitor", "audit"]):
            technique = ATTACK_TACTICS["insufficient_logging"]

        if technique:
            tactics.append({
                "id": f"ATT-{fid}",
                "technique": technique,
                "description": f"Potential attack derived from finding {fid}",
                "severity": f.get("severity", "Informational"),
                "evidence": f.get("evidence", ""),
                "affected": f.get("affected", ""),
                "timestamp": utc_timestamp(),
            })
    return tactics
