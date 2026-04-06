# python_scan.py
# Scans Python files for security vulnerabilities.
# Catches insecure patterns before they reach production.

import re
from pathlib import Path

CHECKS = [
    {
        "id": "PY001",
        "name": "Hardcoded password",
        "pattern": r'(password|passwd|pwd)\s*=\s*["\'][^"\']{3,}["\']',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-798",
        "effort": "Quick",
        "recommendation": "Use environment variables or a secrets manager. Never hardcode credentials in source code"
    },
    {
        "id": "PY002",
        "name": "Hardcoded API key or token",
        "pattern": r'(api_key|apikey|api_token|secret_key|access_key)\s*=\s*["\'][^"\']{8,}["\']',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-798",
        "effort": "Quick",
        "recommendation": "Load secrets from environment variables: os.environ.get('API_KEY')"
    },
    {
        "id": "PY003",
        "name": "Use of eval()",
        "pattern": r'\beval\s*\(',
        "severity": "CRITICAL",
        "risk_score": 95,
        "cwe": "CWE-78",
        "effort": "Medium",
        "recommendation": "Never use eval() with user input — leads to arbitrary code execution. Use ast.literal_eval() for safe evaluation"
    },
    {
        "id": "PY004",
        "name": "Use of exec()",
        "pattern": r'\bexec\s*\(',
        "severity": "CRITICAL",
        "risk_score": 95,
        "cwe": "CWE-78",
        "effort": "Medium",
        "recommendation": "Avoid exec() — arbitrary code execution risk. Refactor to use explicit function calls"
    },
    {
        "id": "PY005",
        "name": "Insecure subprocess with shell=True",
        "pattern": r'subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True',
        "severity": "HIGH",
        "risk_score": 85,
        "cwe": "CWE-78",
        "effort": "Quick",
        "recommendation": "Use shell=False and pass commands as a list. shell=True with user input enables command injection"
    },
    {
        "id": "PY006",
        "name": "Debug mode enabled",
        "pattern": r'debug\s*=\s*True',
        "severity": "HIGH",
        "risk_score": 75,
        "cwe": "CWE-94",
        "effort": "Quick",
        "recommendation": "Never enable debug mode in production. Use environment variables to control debug state"
    },
    {
        "id": "PY007",
        "name": "SSL verification disabled",
        "pattern": r'verify\s*=\s*False',
        "severity": "HIGH",
        "risk_score": 85,
        "cwe": "CWE-295",
        "effort": "Quick",
        "recommendation": "Never disable SSL verification — exposes traffic to MITM attacks. Remove verify=False"
    },
    {
        "id": "PY008",
        "name": "Use of pickle deserialization",
        "pattern": r'\bpickle\.loads?\s*\(',
        "severity": "HIGH",
        "risk_score": 80,
        "cwe": "CWE-502",
        "effort": "Major",
        "recommendation": "Never deserialize pickle data from untrusted sources — leads to arbitrary code execution. Use JSON instead"
    },
    {
        "id": "PY009",
        "name": "Weak hash algorithm MD5",
        "pattern": r'hashlib\.md5\s*\(',
        "severity": "MEDIUM",
        "risk_score": 55,
        "cwe": "CWE-327",
        "effort": "Quick",
        "recommendation": "Replace MD5 with SHA-256 or SHA-3 for security-sensitive hashing"
    },
    {
        "id": "PY010",
        "name": "Weak hash algorithm SHA1",
        "pattern": r'hashlib\.sha1\s*\(',
        "severity": "MEDIUM",
        "risk_score": 50,
        "cwe": "CWE-327",
        "effort": "Quick",
        "recommendation": "Replace SHA1 with SHA-256 or SHA-3 for security-sensitive hashing"
    },
    {
        "id": "PY011",
        "name": "Binding to all interfaces 0.0.0.0",
        "pattern": r'["\']0\.0\.0\.0["\']',
        "severity": "MEDIUM",
        "risk_score": 55,
        "cwe": "CWE-605",
        "effort": "Quick",
        "recommendation": "Bind to specific interfaces only. 0.0.0.0 exposes the service on all network interfaces"
    },
    {
        "id": "PY012",
        "name": "SQL injection risk — string formatting in query",
        "pattern": r'(execute|cursor)\s*\(\s*[f"\'].*(%s|{)',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-89",
        "effort": "Medium",
        "recommendation": "Use parameterized queries. Never format user input directly into SQL strings"
    },
    {
        "id": "PY013",
        "name": "Hardcoded AWS credentials",
        "pattern": r'(AKIA|ASIA)[A-Z0-9]{16}',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-798",
        "effort": "Quick",
        "recommendation": "Remove hardcoded AWS access keys immediately. Use IAM roles or environment variables"
    },
    {
        "id": "PY014",
        "name": "Use of assert for security checks",
        "pattern": r'assert\s+.*(auth|permission|admin|role|access)',
        "severity": "HIGH",
        "risk_score": 80,
        "cwe": "CWE-617",
        "effort": "Medium",
        "recommendation": "Never use assert for security checks — Python -O flag strips assertions at runtime"
    },
    {
        "id": "PY015",
        "name": "Insecure random number generation",
        "pattern": r'\brandom\.(random|randint|choice|shuffle)\s*\(',
        "severity": "MEDIUM",
        "risk_score": 50,
        "cwe": "CWE-338",
        "effort": "Quick",
        "recommendation": "Use secrets module for security-sensitive random values instead of random module"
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
                if line.strip().startswith("#"):
                    continue
                if re.search(check["pattern"], line, re.IGNORECASE):
                    findings.append({
                        "scanner": "Python",
                        "file": str(filepath),
                        "line": i + 1,
                        "check_id": check["id"],
                        "check_name": check["name"],
                        "matched_line": line.strip(),
                        "severity": check["severity"],
                        "risk_score": check["risk_score"],
                        "cwe": check["cwe"],
                        "effort": check["effort"],
                        "recommendation": check["recommendation"]
                    })
    except Exception as e:
        findings.append({
            "scanner": "Python",
            "file": str(filepath),
            "line": 0,
            "check_id": "PY000",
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
    skip_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules"}
    for path in Path(directory).rglob("*.py"):
        if any(skip in path.parts for skip in skip_dirs):
            continue
        findings.extend(scan_file(path, ignore_ids))
    return findings