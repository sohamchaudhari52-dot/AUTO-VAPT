# Project Architecture

## Folder Structure
```
vapt-automation/
│
├── main.py                     # Entry point & CLI handling
├── config.py                   # Global configuration (ports, timeouts, wordlists)
├── requirements.txt            # Python dependencies
│
├── modules/                    # Core scanning modules
│   ├── __init__.py
│   ├── utils.py                # Shared timestamp, header, and URL helpers
│   ├── reconnaissance.py       # DNS, IP resolution, HTTP/HTTPS info, TLS cert basics
│   ├── security_headers.py     # Analyse security-related HTTP response headers
│   ├── port_scanner.py         # Safe TCP connection checks for common ports
│   ├── login_detector.py       # Detect public login/admin pages using a wordlist
│   ├── ssl_checker.py          # Detailed SSL/TLS configuration assessment
│   ├── cookie_analyzer.py      # Evaluate Set-Cookie attributes (Secure, HttpOnly, SameSite)
│   ├── cors_checker.py         # Analyse CORS related headers
│   ├── information_disclosure.py # Look for version leaks, comments, debug info
│   ├── web_security.py         # Robots.txt, sitemap.xml, directory listing, etc.
│   ├── vulnerability_assessment.py # Software version CVE lookup via Vulners
│   ├── nmap_scanner.py         # Optional Nmap wrapper for full TCP port scanning
│   ├── attack_mapping.py       # Map findings to attack tactics & OWASP Top 10
│   └── checklist.py            # Generate the structured security checklist
│
├── report/                     # Reporting back-ends
│   ├── __init__.py
│   ├── html_report.py          # Generate HTML report (Jinja2)
│   ├── json_report.py          # Machine-readable JSON output
│   └── csv_report.py           # CSV export for Excel/Sheets
│
├── templates/                  # HTML/Jinja2 templates
│   └── report_template.html    # Base template for the HTML report
│
├── wordlist/                   # Small wordlists used by scanners
│   └── common_paths.txt        # List of common login/admin paths
│
├── reports/                    # Generated reports are written here
│   └── (generated files)
│
└── README.md                   # Installation, usage, and documentation
```

## High‑Level Flow
1. **CLI (`main.py`)** parses user arguments (target, selected modules, output folder).
2. **Configuration (`config.py`)** provides defaults such as the list of common ports and timeouts.
3. Each **module** implements a single, non‑destructive check and returns a list of findings in a unified dict format:
   ```python
   {
       "id": "SEC-001",
       "title": "Missing Strict‑Transport‑Security header",
       "severity": "Medium",
       "description": "The response does not contain the HSTS header.",
       "evidence": "Header list: ...",
       "status": "FAIL"
   }
   ```
4. The main driver aggregates findings from the enabled modules.
5. **Reporting** modules consume the aggregated list and produce HTML, JSON, and CSV files inside `reports/`.
6. All network interactions use sensible time‑outs, respect the target host only, and never attempt authentication or exploitation.

## Safety Measures
- **Authorization Prompt** – before any network activity the CLI asks the user to confirm they have permission.
- **No Redirect Chaining** – HTTP checks disable automatic redirects (`allow_redirects=False`).
- **No Credential Handling** – the tool never stores or transmits passwords, tokens, or discovered secrets.
- **Graceful Stop** – pressing `Ctrl+C` aborts the scan cleanly.
