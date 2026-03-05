#!/usr/bin/env python3
"""
main.py — Entry point for SQL Injection Scanner.

Usage examples:
    python main.py /var/www/html
    python main.py ./target --output report.json
    python main.py ./target --output report.txt --format txt
    python main.py ./target --quiet
"""

import argparse
import sys
import os

from scanner import scan_directory, print_report, save_report_json, save_report_txt


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='sqli-scanner',
        description='Static analysis tool to detect SQL Injection vulnerabilities.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Supported file types: .php  .py  .js  .java

Examples:
  python main.py /var/www/html
  python main.py ./target --output report.json
  python main.py ./target --output report.txt --format txt
  python main.py ./target --quiet
        """,
    )

    parser.add_argument(
        'directory',
        help='Target directory to scan (scanned recursively).',
    )
    parser.add_argument(
        '--output', '-o',
        metavar='FILE',
        help='Save report to a file (auto-detects format from extension).',
    )
    parser.add_argument(
        '--format', '-f',
        choices=['json', 'txt'],
        default=None,
        help='Output format when --output is given (default: auto from extension).',
    )
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Suppress console output (useful with --output).',
    )
    parser.add_argument(
        '--version', '-v',
        action='version',
        version='SQL Injection Scanner 1.0.0',
    )

    return parser


def resolve_format(output_path: str, fmt: str | None) -> str:
    """Determine output format from --format flag or file extension."""
    if fmt:
        return fmt
    ext = os.path.splitext(output_path)[1].lower()
    if ext == '.json':
        return 'json'
    if ext in ('.txt', '.log'):
        return 'txt'
    # Default fallback
    return 'json'


def main() -> int:
    parser = build_parser()
    args   = parser.parse_args()

    # Validate directory
    if not os.path.isdir(args.directory):
        print(f"[ERROR] Not a directory: {args.directory}", file=sys.stderr)
        return 1

    print(f"Scanning: {os.path.abspath(args.directory)} …")
    results = scan_directory(args.directory)

    # Console output
    if not args.quiet:
        print_report(results, directory=args.directory)

    # File output
    if args.output:
        fmt = resolve_format(args.output, args.format)
        if fmt == 'json':
            save_report_json(results, args.output, directory=args.directory)
        else:
            save_report_txt(results, args.output, directory=args.directory)

    # Exit code: 0 = clean, 1 = vulnerabilities found (useful for CI pipelines)
    return 1 if results else 0


if __name__ == '__main__':
    sys.exit(main())
