# VAPT-Automation

A lightweight, **non-intrusive** Vulnerability Assessment and Penetration Testing (VAPT) automation toolkit written in Python. It performs read-only security posture checks against an authorized target and generates **JSON**, **CSV**, and **HTML** reports.

> **Authorization Notice:** Run this tool only against systems, domains, or applications you own or have explicit written permission to test.

---

## Table of Contents

- [Overview](#overview)
- [Capabilities & Modules](#capabilities--modules)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Reports](#reports)
- [Safety Controls](#safety-controls)
- [Extending the Toolkit](#extending-the-toolkit)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## Overview

`vapt-automation` automates initial passive and low-impact security posture checks. Before making any network connection, the CLI confirms explicit user authorization, runs reconnaissance, executes the selected checks, maps results into a 10-item security checklist, and exports reports in multiple formats.

---

## Capabilities & Modules

### CLI Modules (`main.py`)

| Module | Function | What It Checks |
|--------|----------|----------------|
| `modules/reconnaissance.py` | `run_reconnaissance` | DNS-to-IP resolution, HTTP status and response headers, and TLS certificate metadata |
| `modules/security_headers.py` | `run_security_headers` | Case-insensitive check for `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` |
| `modules/port_scanner.py` | `run_port_scan` | Safe TCP connect checks (`open`, `closed`, `filtered`) across 17 common ports defined in `config.COMMON_PORTS` |
| `modules/login_detector.py` | `run_login_detection` | Probes paths from `wordlist/common_paths.txt` for `200`/redirect responses and `type="password"` forms |
| `modules/ssl_checker.py` | `run_ssl_check` | HTTPS reachability, TLS handshake version, certificate expiration verification, and self-signed detection |
| `modules/cookie_analyzer.py` | `run_cookie_analysis` | Evaluates `Set-Cookie` headers for `Secure`, `HttpOnly`, and `SameSite` flags |
| `modules/cors_checker.py` | `run_cors_check` | Checks presence of `Access-Control-Allow-*` and `Access-Control-Expose-Headers` headers |
| `modules/web_security.py` | `run_web_security` | Checks `robots.txt`, `sitemap.xml`, root directory listing (`Index of`), and common config/backup paths |
| `modules/information_disclosure.py` | `run_information_disclosure` | Scans headers and HTML for server versions, debug traces, HTML comments, and `.map` source map references |
| `modules/vulnerability_assessment.py` | `run_vulnerability_assessment` | Extracts software versions from `Server`, `X-Powered-By`, and TLS issuer fields; queries Vulners if optional `vulners` package is installed |
| `modules/checklist.py` | `generate_checklist` | Maps scan findings to a 10-point high-level security objective checklist (`OBJ-001` to `OBJ-010`) |

### Standalone Utility Modules (`modules/`)

| Module | Function | Purpose |
|--------|----------|---------|
| `modules/nmap_scanner.py` | `run_nmap_scan` | Full TCP SYN port scan (`-sS -p-`) via `python-nmap` with service exposure notes |
| `modules/attack_mapping.py` | `run_attack_mapping` | Translates findings into potential attack tactics and OWASP Top 10 categories |
| `modules/utils.py` | `utc_timestamp`, `get_header_ci`, `normalize_url` | Shared timestamp, case-insensitive header lookup, and URL normalization helpers |

---

## Project Structure

```text
vapt-automation/
├── main.py                         # CLI entry point & scan orchestration
├── config.py                       # Timeouts, common ports, directory paths
├── requirements.txt                # Python dependencies
├── architecture.md                 # Architecture overview & finding schema
├── README.md                       # Project documentation
├── LICENSE                         # MIT License
├── SECURITY.md                     # Authorized use & disclosure policy
├── .gitignore                      # Git ignore rules
├── modules/                        # Security scanning & analysis modules
│   ├── __init__.py
│   ├── utils.py
│   ├── reconnaissance.py
│   ├── security_headers.py
│   ├── port_scanner.py
│   ├── login_detector.py
│   ├── ssl_checker.py
│   ├── cookie_analyzer.py
│   ├── cors_checker.py
│   ├── information_disclosure.py
│   ├── web_security.py
│   ├── vulnerability_assessment.py
│   ├── nmap_scanner.py
│   ├── attack_mapping.py
│   └── checklist.py
├── report/                         # Output generators
│   ├── __init__.py
│   ├── json_report.py
│   ├── csv_report.py
│   └── html_report.py
├── templates/                      # HTML report template
│   └── report_template.html
├── wordlist/                       # Discovery wordlists
│   └── common_paths.txt
└── reports/                        # Generated reports output directory
    └── .gitkeep
```

---

## Prerequisites

- **Python 3.9+**
- **Git**
- **Nmap** *(optional, required only when using `modules/nmap_scanner.py`)*

---

## Installation

```powershell
# 1. Clone the repository
git clone https://github.com/sohamchaudhari52-dot/vapt-automation.git
cd vapt-automation

# 2. Create and activate a virtual environment (Windows PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

On Linux/macOS:
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

---

## Configuration

Global settings live in `config.py`:

- `DEFAULT_TIMEOUT`: Socket/HTTP timeout in seconds (`5`)
- `COMMON_PORTS`: 17 TCP ports checked by `port_scanner.py` (`21`, `22`, `23`, `25`, `53`, `80`, `110`, `143`, `443`, `445`, `3306`, `3389`, `5432`, `6379`, `8080`, `8443`, `27017`)
- `WORDLIST_DIR` / `COMMON_PATHS_FILE`: Points to `wordlist/common_paths.txt`
- `REPORTS_DIR`: Default output folder (`reports/`)
- `TEMPLATE_DIR`: Jinja2 template folder (`templates/`)

---

## Usage

```powershell
# Default scan (reconnaissance + cookie analysis + CORS check)
python main.py --target https://example.com

# Run all CLI modules
python main.py --target https://example.com --full-scan

# Run specific modules
python main.py --target https://example.com --headers
python main.py --target https://example.com --ports
python main.py --target https://example.com --login-check
python main.py --target https://example.com --tls
python main.py --target https://example.com --web-sec
python main.py --target https://example.com --info-disclosure
python main.py --target https://example.com --vuln

# Custom output folder
python main.py --target https://example.com --full-scan --output C:\path\to\reports
```

When started, the CLI prompts for confirmation before sending any request:

```text
WARNING: You must have explicit permission to scan https://example.com.
Do you confirm you are authorized to test this target? (yes/no):
```

---

## Reports

Each run writes three timestamped files to the output directory (`reports/` by default):

- `vapt_report_<YYYYMMDDTHHMMSSZ>.json` — Structured metadata and findings array
- `vapt_report_<YYYYMMDDTHHMMSSZ>.csv` — Spreadsheet table (`ID, Title, Severity, Description, Evidence, Status, Affected, Timestamp`)
- `vapt_report_<YYYYMMDDTHHMMSSZ>.html` — Styled HTML report rendered from `templates/report_template.html`

---

## Safety Controls

- **Interactive Consent Prompt:** Requires typing `yes` before any network call executes.
- **Non-Destructive Checks:** Read-only TCP connect checks and HTTP requests; never attempts brute-force authentication or exploitation.
- **No Redirect Following:** HTTP checks use `allow_redirects=False` to remain strictly on the specified host.
- **Timeouts & Clean Exit:** Uses a 5-second default timeout and handles `SIGINT` (`Ctrl+C`) cleanly.

---

## Extending the Toolkit

Create a module under `modules/` returning findings in the unified dictionary schema:

```python
{
    "id": "CUSTOM-001",
    "title": "Finding title",
    "severity": "Informational | Low | Medium | High | Critical",
    "description": "Detailed observation",
    "evidence": "Observed header, response, or port state",
    "status": "PASS | FAIL",
    "affected": "Target URL or IP",
    "timestamp": "2026-01-01T00:00:00Z",
}
```

---

## Disclaimer

This tool is provided for educational purposes and authorized security assessments only. The authors accept no liability for misuse or damage caused by unauthorized scanning.

---

## License

Licensed under the [MIT License](LICENSE).
