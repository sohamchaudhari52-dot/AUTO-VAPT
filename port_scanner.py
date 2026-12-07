import socket
from typing import List, Dict
from config import COMMON_PORTS, DEFAULT_TIMEOUT
from modules.utils import utc_timestamp

def _check_port(ip: str, port: int, timeout: int = DEFAULT_TIMEOUT) -> str:
    """Attempt a TCP connection to *ip*:*port*.
    Returns one of "open", "closed", "filtered".
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "open"
    except socket.timeout:
        return "filtered"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "filtered"

def run_port_scan(target_ip: str, timeout: int = DEFAULT_TIMEOUT) -> List[Dict]:
    """Scan the *target_ip* for common ports defined in ``config.COMMON_PORTS``.
    Returns a list of finding dictionaries.
    """
    findings = []
    for port, service in COMMON_PORTS.items():
        state = _check_port(target_ip, port, timeout)
        finding = {
            "id": f"PORT-{port}",
            "title": f"Port {port} ({service}) {state}",
            "severity": "Low" if state == "open" else "Informational",
            "description": f"TCP port {port} ({service}) is {state} on {target_ip}.",
            "evidence": f"Connection attempt resulted in state '{state}'.",
            "status": "FAIL" if state == "open" else "PASS",
            "affected": target_ip,
            "timestamp": utc_timestamp(),
        }
        findings.append(finding)
    return findings
