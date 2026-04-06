# github_actions.py
# Scans GitHub Actions workflow files for security misconfigurations.
# Catches insecure CI/CD patterns before they reach production.

import re
from pathlib import Path

CHECKS = [
    {
        "id": "GA001",
        "name": "Hardcoded secret in workflow",
        "pattern": r'(password|secret|key|token)\s*:\s*["\']?[A-Za-z0-9+/]{8,}["\']?',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-798",
        "effort": "Quick",
        "recommendation": "Use GitHub Secrets: ${{ secrets.MY_SECRET }} instead of hardcoded values"
    },
    {
        "id": "GA002",
        "name": "Curl piped to shell",
        "pattern": r'curl\s+.*\|\s*(bash|sh|python)',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-494",
        "effort": "Medium",
        "recommendation": "Never pipe curl to shell in CI — no integrity verification. Download, verify checksum, then execute"
    },
    {
        "id": "GA003",
        "name": "Unpinned GitHub Action",
        "pattern": r'uses:\s+[^@\n]+@(main|master|latest)',
        "severity": "HIGH",
        "risk_score": 80,
        "cwe": "CWE-829",
        "effort": "Quick",
        "recommendation": "Pin actions to a specific commit SHA: uses: actions/checkout@abc1234. Branch/tag references are mutable"
    },
    {
        "id": "GA004",
        "name": "Wildcard write permissions",
        "pattern": r'permissions:\s*write-all',
        "severity": "CRITICAL",
        "risk_score": 95,
        "cwe": "CWE-269",
        "effort": "Medium",
        "recommendation": "Specify minimal permissions per job. Never use write-all — grant only what each job needs"
    },
    {
        "id": "GA005",
        "name": "Pull request trigger with write permissions",
        "pattern": r'on:\s*(pull_request|pull_request_target)',
        "severity": "MEDIUM",
        "risk_score": 55,
        "cwe": "CWE-284",
        "effort": "Medium",
        "recommendation": "Use pull_request instead of pull_request_target where possible. pull_request_target runs with write permissions on fork PRs"
    },
    {
        "id": "GA006",
        "name": "Secrets printed to logs",
        "pattern": r'echo\s+\$\{\{\s*secrets\.',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-532",
        "effort": "Quick",
        "recommendation": "Never echo secrets to logs. GitHub masks known secrets but custom patterns may leak"
    },
    {
        "id": "GA007",
        "name": "Self-hosted runner on public repo",
        "pattern": r'runs-on:\s*self-hosted',
        "severity": "HIGH",
        "risk_score": 75,
        "cwe": "CWE-284",
        "effort": "Major",
        "recommendation": "Self-hosted runners on public repos are vulnerable to malicious PRs executing arbitrary code on your infrastructure"
    },
    {
        "id": "GA008",
        "name": "Unsanitized GitHub context in run step",
        "pattern": r'\$\{\{\s*github\.(event|head_commit|pull_request)\.',
        "severity": "HIGH",
        "risk_score": 80,
        "cwe": "CWE-78",
        "effort": "Medium",
        "recommendation": "Never use github context values directly in run steps — leads to script injection. Use environment variables as intermediary"
    },
    {
        "id": "GA009",
        "name": "AWS credentials in environment",
        "pattern": r'(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY)\s*:\s*["\']?[A-Za-z0-9+/]{16,}',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-798",
        "effort": "Quick",
        "recommendation": "Use OIDC federation with AWS instead of long-lived credentials. Configure aws-actions/configure-aws-credentials with role-to-assume"
    },
    {
        "id": "GA010",
        "name": "Continue on error enabled",
        "pattern": r'continue-on-error:\s*true',
        "severity": "MEDIUM",
        "risk_score": 45,
        "cwe": "CWE-390",
        "effort": "Quick",
        "recommendation": "Avoid continue-on-error: true for security-sensitive steps — failures should block the pipeline"
    },
    {
        "id": "GA011",
        "name": "No timeout set on job",
        "pattern": r'^\s+runs-on:',
        "severity": "LOW",
        "risk_score": 25,
        "cwe": "CWE-400",
        "effort": "Quick",
        "recommendation": "Set timeout-minutes on jobs to prevent runaway builds from consuming runner resources"
    },
    {
        "id": "GA012",
        "name": "Workflow dispatch without input validation",
        "pattern": r'workflow_dispatch:',
        "severity": "LOW",
        "risk_score": 30,
        "cwe": "CWE-20",
        "effort": "Medium",
        "recommendation": "Validate and sanitize workflow_dispatch inputs before using them in run steps"
    }
]

def scan_file(filepath, ignore_ids=None):
    ignore_ids = ignore_ids or []
    findings = []
    try:
        content = open(filepath, "r", encoding="utf-8").read()
        lines = content.splitlines()

        for check in CHECKS:
            if check["id"] in ignore_ids:
                continue
            for i, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if re.search(check["pattern"], stripped, re.IGNORECASE):
                    findings.append({
                        "scanner": "GitHub Actions",
                        "file": str(filepath),
                        "line": i + 1,
                        "check_id": check["id"],
                        "check_name": check["name"],
                        "matched_line": stripped,
                        "severity": check["severity"],
                        "risk_score": check["risk_score"],
                        "cwe": check["cwe"],
                        "effort": check["effort"],
                        "recommendation": check["recommendation"]
                    })
    except Exception as e:
        findings.append({
            "scanner": "GitHub Actions",
            "file": str(filepath),
            "line": 0,
            "check_id": "GA000",
            "check_name": "Scan error",
            "matched_line": "",
            "severity": "LOW",
            "risk_score": 0,
            "cwe": "N/A",
            "effort": "N/A",
            "recommendation": f"Could not scan file: {e}"
        })
    return findings

def scan_directory(directory=".", ignore_ids=None):
    findings = []
    for path in Path(directory).rglob("*.yml"):
        if ".github/workflows" in str(path) or "github/workflows" in str(path):
            findings.extend(scan_file(path, ignore_ids))
    for path in Path(directory).rglob("*.yaml"):
        if ".github/workflows" in str(path) or "github/workflows" in str(path):
            findings.extend(scan_file(path, ignore_ids))
    return findings