import argparse
import sys
import os
import signal
from pathlib import Path
from datetime import datetime, timezone

from colorama import init as colorama_init, Fore, Style
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

# Import project modules
from config import REPORTS_DIR, DEFAULT_TIMEOUT
from modules.reconnaissance import run_reconnaissance
from modules.security_headers import run_security_headers
from modules.port_scanner import run_port_scan
from modules.login_detector import run_login_detection
from modules.ssl_checker import run_ssl_check
from modules.vulnerability_assessment import run_vulnerability_assessment
from modules.cookie_analyzer import run_cookie_analysis
from modules.cors_checker import run_cors_check
from modules.information_disclosure import run_information_disclosure
from modules.web_security import run_web_security
from modules.checklist import generate_checklist
from report.json_report import write_json_report
from report.csv_report import write_csv_report
from report.html_report import write_html_report

colorama_init(autoreset=True)
console = Console()

def confirm_authorization(target):
    console.print(f"[bold red]WARNING:[/bold red] You must have explicit permission to scan {target}.")
    try:
        answer = input("Do you confirm you are authorized to test this target? (yes/no): ")
    except EOFError:
        return False
    return answer.strip().lower() == "yes"

def handle_sigint(signum, frame):
    console.print("\n[bold yellow]Scan interrupted by user. Exiting...[/bold yellow]")
    sys.exit(0)

signal.signal(signal.SIGINT, handle_sigint)

def main():
    parser = argparse.ArgumentParser(description="Lightweight VAPT Automation Tool")
    parser.add_argument("--target", required=True, help="Target URL or domain (e.g., https://example.com)")
    parser.add_argument("--output", default=str(REPORTS_DIR), help="Directory to store generated reports")
    parser.add_argument("--full-scan", action="store_true", help="Run all available modules")
    parser.add_argument("--headers", action="store_true", help="Run security headers analysis")
    parser.add_argument("--ports", action="store_true", help="Run common ports exposure assessment")
    parser.add_argument("--login-check", action="store_true", help="Run exposed login page detection")
    parser.add_argument("--tls", action="store_true", help="Run SSL/TLS configuration assessment")
    parser.add_argument("--web-sec", action="store_true", help="Run basic web security checks")
    parser.add_argument("--info-disclosure", action="store_true", help="Run information disclosure checks")
    parser.add_argument("--vuln", action="store_true", help="Run known vulnerability lookup based on disclosed software versions")
    args = parser.parse_args()

    if not confirm_authorization(args.target):
        console.print(Fore.RED + "Authorization not confirmed. Exiting.")
        sys.exit(1)

    os.makedirs(args.output, exist_ok=True)
    findings = []
    start_time = datetime.now(timezone.utc)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}")
    ) as progress:
        # Reconnaissance (always run)
        task = progress.add_task("Running reconnaissance...", total=None)
        recon_data, recon_findings = run_reconnaissance(args.target, timeout=DEFAULT_TIMEOUT)
        findings.extend(recon_findings)
        progress.remove_task(task)

        # Conditional modules
        if args.full_scan or args.headers:
            task = progress.add_task("Analyzing security headers...", total=None)
            findings.extend(run_security_headers(recon_data))
            progress.remove_task(task)

        if args.full_scan or args.ports:
            task = progress.add_task("Scanning common ports...", total=None)
            if recon_data.get("ip"):
                findings.extend(run_port_scan(recon_data["ip"], timeout=DEFAULT_TIMEOUT))
            else:
                findings.append({
                    "id": "PORT-SKIP",
                    "title": "Port scan skipped",
                    "severity": "Informational",
                    "description": "Target IP could not be resolved; skipped TCP port checks.",
                    "evidence": "",
                    "status": "FAIL",
                    "affected": args.target,
                    "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                })
            progress.remove_task(task)

        if args.full_scan or args.login_check:
            task = progress.add_task("Detecting public login pages...", total=None)
            findings.extend(run_login_detection(args.target, timeout=DEFAULT_TIMEOUT))
            progress.remove_task(task)

        if args.full_scan or args.tls:
            task = progress.add_task("Checking SSL/TLS configuration...", total=None)
            findings.extend(run_ssl_check(args.target, timeout=DEFAULT_TIMEOUT))
            progress.remove_task(task)

        if args.full_scan or args.web_sec:
            task = progress.add_task("Running web security checks...", total=None)
            findings.extend(run_web_security(args.target, timeout=DEFAULT_TIMEOUT))
            progress.remove_task(task)

        # Cookie and CORS analysis (always run after recon for simplicity)
        task = progress.add_task("Analyzing cookies...", total=None)
        findings.extend(run_cookie_analysis(recon_data))
        progress.remove_task(task)

        task = progress.add_task("Analyzing CORS configuration...", total=None)
        findings.extend(run_cors_check(recon_data))
        progress.remove_task(task)

        if args.full_scan or args.info_disclosure:
            task = progress.add_task("Checking for information disclosure...", total=None)
            findings.extend(run_information_disclosure(recon_data, timeout=DEFAULT_TIMEOUT))
            progress.remove_task(task)

        if args.full_scan or args.vuln:
            task = progress.add_task("Looking up known vulnerabilities...", total=None)
            findings.extend(run_vulnerability_assessment(recon_data))
            progress.remove_task(task)

    # Generate checklist based on findings
    checklist = generate_checklist(findings)

    end_time = datetime.now(timezone.utc)
    meta = {
        "target": args.target,
        "scan_start": start_time.isoformat().replace("+00:00", "Z"),
        "scan_end": end_time.isoformat().replace("+00:00", "Z"),
        "duration_seconds": (end_time - start_time).total_seconds(),
        "total_findings": len(findings),
    }

    # Write reports
    write_json_report(findings, meta, args.output)
    write_csv_report(findings, meta, args.output)
    write_html_report(findings, checklist, meta, args.output)

    console.print(Fore.GREEN + "\nScan completed. Reports saved to: " + args.output)

if __name__ == "__main__":
    main()
