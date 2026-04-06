# main.py
# CI/CD Security Scanner entry point.
# Scans Terraform, Python, Dockerfile, and GitHub Actions files.
# Supports severity filtering, ignore rules, baseline comparison,
# and outputs HTML, JSON, and SARIF reports.

import json
import os
import sys
import argparse
from datetime import datetime, timezone
from pathlib import Path

from scanners import terraform, python_scan, dockerfile, github_actions
from scanners.report import generate_html_report, generate_json_report, generate_sarif_report

# -----------------------------------------------
# IGNORE RULES
# -----------------------------------------------

def load_ignore_rules(directory="."):
    ignore_path = Path(directory) / ".scannerignore"
    ignore_ids = []
    if ignore_path.exists():
        for line in ignore_path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                ignore_ids.append(line)
        print(f"  Loaded {len(ignore_ids)} ignore rule(s) from .scannerignore")
    return ignore_ids

# -----------------------------------------------
# BASELINE COMPARISON
# -----------------------------------------------

def load_baseline(baseline_path):
    if not Path(baseline_path).exists():
        return []
    with open(baseline_path) as f:
        data = json.load(f)
    return data.get("findings", [])

def filter_new_findings(findings, baseline):
    baseline_keys = set(
        (f["file"], f["line"], f["check_id"])
        for f in baseline
    )
    return [
        f for f in findings
        if (f["file"], f["line"], f["check_id"]) not in baseline_keys
    ]

# -----------------------------------------------
# ARGUMENT PARSER
# -----------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(description="CI/CD Security Scanner")
    parser.add_argument("--directory", "-d", default=".", help="Directory to scan (default: current directory)")
    parser.add_argument("--severity", "-s", default="LOW", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], help="Minimum severity to report (default: LOW)")
    parser.add_argument("--baseline", "-b", default=None, help="Path to baseline JSON to compare against")
    parser.add_argument("--output", "-o", default="output", help="Output directory for reports (default: output)")
    parser.add_argument("--fail-on", "-f", default="CRITICAL", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], help="Exit with non-zero code if findings at this severity or above exist (default: CRITICAL)")
    parser.add_argument("--scanners", nargs="+", default=["terraform", "python", "dockerfile", "github_actions"], choices=["terraform", "python", "dockerfile", "github_actions"], help="Which scanners to run")
    return parser.parse_args()

# -----------------------------------------------
# MAIN
# -----------------------------------------------

def run_scanner():
    args = parse_args()
    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}

    print("\n" + "=" * 55)
    print("  CI/CD SECURITY SCANNER")
    print("=" * 55 + "\n")

    print(f"  Scanning: {os.path.abspath(args.directory)}")
    print(f"  Min severity: {args.severity}")
    print(f"  Fail on: {args.fail_on}")
    print()

    # Load ignore rules
    ignore_ids = load_ignore_rules(args.directory)

    # Run scanners
    all_findings = []

    scanner_map = {
        "terraform": ("Terraform", terraform.scan_directory),
        "python": ("Python", python_scan.scan_directory),
        "dockerfile": ("Dockerfile", dockerfile.scan_directory),
        "github_actions": ("GitHub Actions", github_actions.scan_directory)
    }

    print("[1] Running scanners...")
    for key in args.scanners:
        label, scan_fn = scanner_map[key]
        try:
            findings = scan_fn(args.directory, ignore_ids)
            all_findings.extend(findings)
            print(f"  {label}: {len(findings)} finding(s)")
        except Exception as e:
            print(f"  {label}: failed — {e}")

    # Apply baseline comparison
    if args.baseline:
        print(f"\n[2] Comparing against baseline: {args.baseline}")
        baseline = load_baseline(args.baseline)
        before = len(all_findings)
        all_findings = filter_new_findings(all_findings, baseline)
        print(f"  Suppressed {before - len(all_findings)} existing finding(s)")
    else:
        print("\n[2] No baseline — reporting all findings")

    # Filter by severity
    filtered = [
        f for f in all_findings
        if severity_order.get(f["severity"], 0) >= severity_order.get(args.severity, 0)
    ]

    # Sort by risk score
    filtered.sort(key=lambda f: f["risk_score"], reverse=True)

    # Print results
    print(f"\n[3] Results ({len(filtered)} findings at {args.severity}+ severity)\n")
    for f in filtered:
        print(f"  [{f['severity']}] {f['check_id']} {f['scanner']} — {f['file']}:{f['line']}")
        print(f"    {f['check_name']}")
        print(f"    Code: {f['matched_line'][:80]}")
        print(f"    Fix: {f['recommendation']}")
        print(f"    CWE: {f.get('cwe', 'N/A')} | Effort: {f.get('effort', 'N/A')}")
        print()

    # Summary
    critical = sum(1 for f in filtered if f["severity"] == "CRITICAL")
    high = sum(1 for f in filtered if f["severity"] == "HIGH")
    medium = sum(1 for f in filtered if f["severity"] == "MEDIUM")
    low = sum(1 for f in filtered if f["severity"] == "LOW")

    print(f"  CRITICAL: {critical}")
    print(f"  HIGH:     {high}")
    print(f"  MEDIUM:   {medium}")
    print(f"  LOW:      {low}")

    # Generate reports
    print(f"\n[4] Generating reports...")
    os.makedirs(args.output, exist_ok=True)

    generate_html_report(filtered, os.path.join(args.output, "scanner_report.html"))
    generate_json_report(all_findings, os.path.join(args.output, "scanner_report.json"))
    generate_sarif_report(filtered, os.path.join(args.output, "scanner_report.sarif"))

    # Save current scan as new baseline
    baseline_out = os.path.join(args.output, "baseline.json")
    generate_json_report(all_findings, baseline_out)
    print(f"  Baseline saved to {baseline_out}")

    # Exit code
    print("\n[5] Build gate check...")
    if args.fail_on != "NONE":
        blocking = [
            f for f in filtered
            if severity_order.get(f["severity"], 0) >= severity_order.get(args.fail_on, 0)
        ]
        if blocking:
            print(f"  FAILED — {len(blocking)} finding(s) at {args.fail_on}+ severity")
            print("  Pipeline should be blocked.")
            sys.exit(1)
        else:
            print(f"  PASSED — no findings at {args.fail_on}+ severity")
    else:
        print("  Build gate disabled (--fail-on NONE)")

    print("\nDone.")

run_scanner()