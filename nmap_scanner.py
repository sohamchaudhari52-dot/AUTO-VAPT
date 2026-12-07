try:
    import nmap
except ImportError:
    nmap = None
from typing import List, Dict
from config import DEFAULT_TIMEOUT
from modules.utils import utc_timestamp

# Mapping of service names (as reported by nmap) to a brief potential exploit note
SERVICE_EXPOSURES = {
    "mysql": "Potential for SQL injection / credential brute‑force",
    "pgsql": "Potential for SQL injection / credential brute‑force",
    "postgresql": "Potential for SQL injection / credential brute‑force",
    "mssql": "Potential for SQL injection / credential brute‑force",
    "mongodb": "Potential for NoSQL injection / unauthorized data access",
    "http": "Web server – possible XSS, CSRF, directory traversal, etc.",
    "https": "Web server – possible XSS, insecure TLS, etc.",
    "ftp": "File transfer – possible command injection, anonymous login",
    "ssh": "Remote access – possible brute‑force, credential reuse",
    "smtp": "Mail server – possible open relay, injection",
    "telnet": "Clear‑text login – credential theft",
    "rdp": "Remote Desktop – possible credential brute‑force",
    "smb": "File sharing – possible SMB relay, SMBv1 exploits",
    "redis": "Unauthenticated access to in‑memory store",
    "memcached": "Unauthenticated cache access",
    "dns": "Potential DNS cache poisoning or amplification",
    "rpcbind": "Potential for RPC service abuse",
}

def run_nmap_scan(target: str, timeout: int = DEFAULT_TIMEOUT) -> List[Dict]:
    """Perform a **full‑range** Nmap scan (all 65535 TCP ports) on *target*.
    Returns findings in the unified dict format, including a ``potential_exploit``
    note when the service is recognised.
    """
    if nmap is None:
        return [{
            "id": "NMAP-ERR",
            "title": "python-nmap is not installed",
            "severity": "Informational",
            "description": "Install python-nmap and the Nmap binary to run full Nmap scans.",
            "evidence": "",
            "status": "FAIL",
            "affected": target,
            "timestamp": utc_timestamp(),
        }]
    scanner = nmap.PortScanner()
    # "-p-" scans all ports; "-sS" = SYN scan; host‑timeout limits per‑host duration.
    arguments = f"-sS -p- --host-timeout {timeout}s"
    try:
        scanner.scan(hosts=target, arguments=arguments)
    except Exception as e:
        return [{
            "id": "NMAP-ERR",
            "title": "Nmap execution failed",
            "severity": "High",
            "description": str(e),
            "evidence": "",
            "status": "FAIL",
            "affected": target,
            "timestamp": utc_timestamp(),
        }]

    findings: List[Dict] = []
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port in scanner[host][proto].keys():
                info = scanner[host][proto][port]
                state = info.get('state')
                service_name = (info.get('name') or "").lower()
                product = info.get('product', '')
                version = info.get('version', '')
                exploit_hint = SERVICE_EXPOSURES.get(service_name, "")
                findings.append({
                    "id": f"NMAP-{port}",
                    "title": f"Nmap port {port}/{proto.upper()} {state}",
                    "severity": "Low" if state == "open" else "Informational",
                    "description": f"Port {port}/{proto.upper()} is {state} on {host}.",
                    "evidence": f"Service: {service_name}, Product: {product} {version}".strip(),
                    "status": "FAIL" if state == "open" else "PASS",
                    "affected": host,
                    "potential_exploit": exploit_hint,
                    "timestamp": utc_timestamp(),
                })
    return findings
