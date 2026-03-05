"""
reporter.py — Formats and outputs scan results.

Supports: console (colored), JSON file, plain-text file.
"""

import json
import os
from datetime import datetime

# ANSI color codes (fallback to empty strings if not supported)
try:
    import sys
    _USE_COLOR = sys.stdout.isatty()
except Exception:
    _USE_COLOR = False

RED    = '\033[91m' if _USE_COLOR else ''
YELLOW = '\033[93m' if _USE_COLOR else ''
CYAN   = '\033[96m' if _USE_COLOR else ''
GREEN  = '\033[92m' if _USE_COLOR else ''
BOLD   = '\033[1m'  if _USE_COLOR else ''
RESET  = '\033[0m'  if _USE_COLOR else ''

RISK_COLOR = {
    'High':   RED,
    'Medium': YELLOW,
    'Low':    CYAN,
}


# ---------------------------------------------------------------------------
# Console report
# ---------------------------------------------------------------------------

def print_report(vulnerabilities: list[dict], directory: str = '') -> None:
    """Print a human-readable, colored report to stdout."""
    total = len(vulnerabilities)
    ts    = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    print(f"\n{BOLD}{'=' * 60}{RESET}")
    print(f"{BOLD}  SQL Injection Scanner — Report{RESET}")
    print(f"  Scanned : {directory or 'N/A'}")
    print(f"  Time    : {ts}")
    print(f"{BOLD}{'=' * 60}{RESET}\n")

    if not vulnerabilities:
        print(f"{GREEN}✔  No SQL Injection vulnerabilities found.{RESET}\n")
        return

    # Group by risk
    high   = [v for v in vulnerabilities if v['risk'] == 'High']
    medium = [v for v in vulnerabilities if v['risk'] == 'Medium']
    low    = [v for v in vulnerabilities if v['risk'] == 'Low']

    print(f"  {BOLD}Total findings : {total}{RESET}")
    print(f"  {RED}High   : {len(high)}{RESET}")
    print(f"  {YELLOW}Medium : {len(medium)}{RESET}")
    print(f"  {CYAN}Low    : {len(low)}{RESET}\n")
    print(f"{BOLD}{'-' * 60}{RESET}\n")

    for idx, vuln in enumerate(vulnerabilities, start=1):
        color = RISK_COLOR.get(vuln['risk'], '')
        rel_path = os.path.relpath(vuln['file'], directory) if directory else vuln['file']

        print(f"  [{color}{vuln['risk']}{RESET}]  Finding #{idx}")
        print(f"  File : {rel_path}  (line {vuln['line']})")
        print(f"  Desc : {vuln['description']}")
        print(f"  Code : {CYAN}{vuln['code']}{RESET}")
        print()

    print(f"{BOLD}{'=' * 60}{RESET}\n")


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def save_report_json(vulnerabilities: list[dict], output_path: str, directory: str = '') -> None:
    """Save results as a structured JSON file."""
    report = {
        'meta': {
            'scanner':   'SQL Injection Scanner',
            'timestamp': datetime.now().isoformat(),
            'directory': directory,
            'total':     len(vulnerabilities),
            'summary': {
                'High':   sum(1 for v in vulnerabilities if v['risk'] == 'High'),
                'Medium': sum(1 for v in vulnerabilities if v['risk'] == 'Medium'),
                'Low':    sum(1 for v in vulnerabilities if v['risk'] == 'Low'),
            },
        },
        'vulnerabilities': vulnerabilities,
    }
    with open(output_path, 'w', encoding='utf-8') as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(f"\n{GREEN}✔  JSON report saved → {output_path}{RESET}")


# ---------------------------------------------------------------------------
# Plain-text report
# ---------------------------------------------------------------------------

def save_report_txt(vulnerabilities: list[dict], output_path: str, directory: str = '') -> None:
    """Save results as a plain-text file (CI/CD friendly)."""
    lines = []
    ts    = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    lines.append('=' * 60)
    lines.append('SQL Injection Scanner — Report')
    lines.append(f'Scanned : {directory or "N/A"}')
    lines.append(f'Time    : {ts}')
    lines.append('=' * 60)
    lines.append('')

    if not vulnerabilities:
        lines.append('No SQL Injection vulnerabilities found.')
    else:
        lines.append(f'Total findings : {len(vulnerabilities)}')
        for idx, vuln in enumerate(vulnerabilities, start=1):
            rel = os.path.relpath(vuln['file'], directory) if directory else vuln['file']
            lines.append('')
            lines.append(f'[{vuln["risk"]}] Finding #{idx}')
            lines.append(f'  File : {rel}  (line {vuln["line"]})')
            lines.append(f'  Desc : {vuln["description"]}')
            lines.append(f'  Code : {vuln["code"]}')

    lines.append('')
    lines.append('=' * 60)

    with open(output_path, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))
    print(f"\n{GREEN}✔  Text report saved → {output_path}{RESET}")
