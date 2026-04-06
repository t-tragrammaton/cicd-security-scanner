# dockerfile.py
# Scans Dockerfiles for security misconfigurations.
# Catches insecure container build patterns before deployment.

import re
from pathlib import Path

CHECKS = [
    {
        "id": "DF001",
        "name": "Running as root user",
        "pattern": r'^USER\s+root',
        "severity": "CRITICAL",
        "risk_score": 95,
        "cwe": "CWE-250",
        "effort": "Quick",
        "recommendation": "Add a non-root USER instruction. Create a dedicated user: RUN useradd -m appuser && USER appuser"
    },
    {
        "id": "DF002",
        "name": "No USER instruction — defaults to root",
        "pattern": None,
        "severity": "HIGH",
        "risk_score": 80,
        "cwe": "CWE-250",
        "effort": "Quick",
        "recommendation": "Always specify a non-root USER in your Dockerfile"
    },
    {
        "id": "DF003",
        "name": "Using latest image tag",
        "pattern": r'^FROM\s+\S+:latest',
        "severity": "MEDIUM",
        "risk_score": 55,
        "cwe": "CWE-829",
        "effort": "Quick",
        "recommendation": "Pin base images to specific versions or SHA digests for reproducible builds"
    },
    {
        "id": "DF004",
        "name": "Using bare FROM with no tag",
        "pattern": r'^FROM\s+[^\s:@]+\s*$',
        "severity": "MEDIUM",
        "risk_score": 50,
        "cwe": "CWE-829",
        "effort": "Quick",
        "recommendation": "Always specify an explicit version tag or digest in FROM instructions"
    },
    {
        "id": "DF005",
        "name": "Hardcoded secret in ENV",
        "pattern": r'^ENV\s+.*(password|secret|key|token)\s*=?\s*\S+',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-798",
        "effort": "Medium",
        "recommendation": "Never put secrets in ENV instructions — they are visible in image layers and docker inspect. Use runtime secrets injection"
    },
    {
        "id": "DF006",
        "name": "Hardcoded secret in ARG",
        "pattern": r'^ARG\s+.*(password|secret|key|token)',
        "severity": "HIGH",
        "risk_score": 85,
        "cwe": "CWE-798",
        "effort": "Medium",
        "recommendation": "Never pass secrets as build ARGs — they appear in build history. Use Docker secrets or runtime environment variables"
    },
    {
        "id": "DF007",
        "name": "ADD instead of COPY",
        "pattern": r'^ADD\s+https?://',
        "severity": "MEDIUM",
        "risk_score": 50,
        "cwe": "CWE-494",
        "effort": "Quick",
        "recommendation": "Use COPY instead of ADD for local files. If downloading, verify checksums explicitly"
    },
    {
        "id": "DF008",
        "name": "Curl piped to shell",
        "pattern": r'curl\s+.*\|\s*(bash|sh|python)',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-494",
        "effort": "Medium",
        "recommendation": "Never pipe curl to shell — no integrity verification. Download, verify checksum, then execute separately"
    },
    {
        "id": "DF009",
        "name": "Exposed sensitive port SSH",
        "pattern": r'^EXPOSE\s+22\b',
        "severity": "HIGH",
        "risk_score": 80,
        "cwe": "CWE-284",
        "effort": "Quick",
        "recommendation": "Do not expose SSH in containers. Use kubectl exec or AWS SSM Session Manager for shell access"
    },
    {
        "id": "DF010",
        "name": "Exposed sensitive port database",
        "pattern": r'^EXPOSE\s+(3306|5432|27017|6379|9200)\b',
        "severity": "HIGH",
        "risk_score": 75,
        "cwe": "CWE-284",
        "effort": "Quick",
        "recommendation": "Do not expose database ports directly. Access databases through application layer only"
    },
    {
        "id": "DF011",
        "name": "apt-get without version pinning",
        "pattern": r'apt-get\s+install\s+(?!.*=)[a-z]',
        "severity": "LOW",
        "risk_score": 30,
        "cwe": "CWE-829",
        "effort": "Quick",
        "recommendation": "Pin package versions in apt-get install for reproducible builds: apt-get install nginx=1.18.*"
    },
    {
        "id": "DF012",
        "name": "No HEALTHCHECK instruction",
        "pattern": None,
        "severity": "LOW",
        "risk_score": 25,
        "cwe": "CWE-390",
        "effort": "Quick",
        "recommendation": "Add a HEALTHCHECK instruction so orchestrators can detect unhealthy containers"
    },
    {
        "id": "DF013",
        "name": "COPY . . copies everything including secrets",
        "pattern": r'^COPY\s+\.\s+\.',
        "severity": "MEDIUM",
        "risk_score": 55,
        "cwe": "CWE-732",
        "effort": "Quick",
        "recommendation": "Use a .dockerignore file to exclude .env, credentials, .git, and other sensitive files from COPY . ."
    },
    {
        "id": "DF014",
        "name": "wget piped to shell",
        "pattern": r'wget\s+.*\|\s*(bash|sh|python)',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-494",
        "effort": "Medium",
        "recommendation": "Never pipe wget to shell. Download, verify checksum, then execute separately"
    },
    {
        "id": "DF015",
        "name": "Privileged apt-get without cleanup",
        "pattern": r'apt-get\s+install(?!.*rm -rf /var/lib/apt)',
        "severity": "LOW",
        "risk_score": 20,
        "cwe": "CWE-400",
        "effort": "Quick",
        "recommendation": "Clean apt cache after install: && rm -rf /var/lib/apt/lists/* to reduce image size and attack surface"
    }
]

def scan_file(filepath, ignore_ids=None):
    ignore_ids = ignore_ids or []
    findings = []
    try:
        content = open(filepath, "r", encoding="utf-8").read()
        lines = content.splitlines()
        has_user = any(re.match(r'^USER\s+(?!root)', line.strip()) for line in lines)
        has_healthcheck = any(line.strip().startswith("HEALTHCHECK") for line in lines)

        for check in CHECKS:
            if check["id"] in ignore_ids:
                continue

            if check["id"] == "DF002":
                if not has_user:
                    findings.append({
                        "scanner": "Dockerfile",
                        "file": str(filepath),
                        "line": 0,
                        "check_id": check["id"],
                        "check_name": check["name"],
                        "matched_line": "No USER instruction found",
                        "severity": check["severity"],
                        "risk_score": check["risk_score"],
                        "cwe": check["cwe"],
                        "effort": check["effort"],
                        "recommendation": check["recommendation"]
                    })
                continue

            if check["id"] == "DF012":
                if not has_healthcheck:
                    findings.append({
                        "scanner": "Dockerfile",
                        "file": str(filepath),
                        "line": 0,
                        "check_id": check["id"],
                        "check_name": check["name"],
                        "matched_line": "No HEALTHCHECK instruction found",
                        "severity": check["severity"],
                        "risk_score": check["risk_score"],
                        "cwe": check["cwe"],
                        "effort": check["effort"],
                        "recommendation": check["recommendation"]
                    })
                continue

            for i, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if re.search(check["pattern"], stripped, re.IGNORECASE):
                    findings.append({
                        "scanner": "Dockerfile",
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
            "scanner": "Dockerfile",
            "file": str(filepath),
            "line": 0,
            "check_id": "DF000",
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
    for path in Path(directory).rglob("Dockerfile*"):
        findings.extend(scan_file(path, ignore_ids))
    return findings