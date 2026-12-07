import os
from pathlib import Path

# Base directory of the project
BASE_DIR = Path(__file__).resolve().parent

# Default timeout for network operations (seconds)
DEFAULT_TIMEOUT = 5

# Common ports to scan (port: description)
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP Alternative",
    8443: "HTTPS Alternative",
    27017: "MongoDB",
}

# Path to wordlists
WORDLIST_DIR = BASE_DIR / "wordlist"
COMMON_PATHS_FILE = WORDLIST_DIR / "common_paths.txt"

# Reporting output directory (default)
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(exist_ok=True)

# Jinja2 templates directory
TEMPLATE_DIR = BASE_DIR / "templates"
