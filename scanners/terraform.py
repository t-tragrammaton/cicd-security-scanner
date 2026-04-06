# terraform.py
# Scans Terraform files for security misconfigurations.
# Catches issues before infrastructure gets deployed.

import re
from pathlib import Path

CHECKS = [
    {
        "id": "TF001",
        "name": "Hardcoded credentials",
        "pattern": r'(password|secret|key|token)\s*=\s*"[^"]{3,}"',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-798",
        "effort": "Quick",
        "recommendation": "Use variables or AWS Secrets Manager. Never hardcode credentials in Terraform files"
    },
    {
        "id": "TF002",
        "name": "Public S3 bucket ACL",
        "pattern": r'acl\s*=\s*"public-read"',
        "severity": "CRITICAL",
        "risk_score": 95,
        "cwe": "CWE-732",
        "effort": "Quick",
        "recommendation": "Remove public-read ACL. Use aws_s3_bucket_public_access_block to block all public access"
    },
    {
        "id": "TF003",
        "name": "Unrestricted ingress 0.0.0.0/0",
        "pattern": r'cidr_blocks\s*=\s*\[?"0\.0\.0\.0/0"',
        "severity": "HIGH",
        "risk_score": 85,
        "cwe": "CWE-284",
        "effort": "Quick",
        "recommendation": "Restrict CIDR blocks to known IP ranges. Never open 0.0.0.0/0 unless explicitly required"
    },
    {
        "id": "TF004",
        "name": "Wildcard IAM action",
        "pattern": r'"Action"\s*:\s*["\[]\s*"\*"',
        "severity": "CRITICAL",
        "risk_score": 100,
        "cwe": "CWE-269",
        "effort": "Medium",
        "recommendation": "Replace wildcard Action with specific IAM actions following least privilege"
    },
    {
        "id": "TF005",
        "name": "HTTP listener instead of HTTPS",
        "pattern": r'protocol\s*=\s*"HTTP"',
        "severity": "HIGH",
        "risk_score": 80,
        "cwe": "CWE-319",
        "effort": "Quick",
        "recommendation": "Use HTTPS listeners only. Redirect HTTP to HTTPS at the load balancer level"
    },
    {
        "id": "TF006",
        "name": "Unencrypted RDS storage",
        "pattern": r'storage_encrypted\s*=\s*false',
        "severity": "HIGH",
        "risk_score": 80,
        "cwe": "CWE-311",
        "effort": "Major",
        "recommendation": "Set storage_encrypted = true on all RDS instances. Note: requires replacement of existing instance"
    },
    {
        "id": "TF007",
        "name": "Deletion protection disabled",
        "pattern": r'deletion_protection\s*=\s*false',
        "severity": "MEDIUM",
        "risk_score": 55,
        "cwe": "CWE-693",
        "effort": "Quick",
        "recommendation": "Set deletion_protection = true on production databases and load balancers"
    },
    {
        "id": "TF008",
        "name": "Skip final snapshot on RDS",
        "pattern": r'skip_final_snapshot\s*=\s*true',
        "severity": "MEDIUM",
        "risk_score": 50,
        "cwe": "CWE-693",
        "effort": "Quick",
        "recommendation": "Set skip_final_snapshot = false for production RDS instances to prevent data loss"
    },
    {
        "id": "TF009",
        "name": "Publicly accessible RDS",
        "pattern": r'publicly_accessible\s*=\s*true',
        "severity": "CRITICAL",
        "risk_score": 95,
        "cwe": "CWE-284",
        "effort": "Quick",
        "recommendation": "Set publicly_accessible = false. Access RDS via VPC only"
    },
    {
        "id": "TF010",
        "name": "CloudTrail logging disabled",
        "pattern": r'enable_logging\s*=\s*false',
        "severity": "HIGH",
        "risk_score": 75,
        "cwe": "CWE-778",
        "effort": "Quick",
        "recommendation": "Enable CloudTrail logging for all regions to maintain audit trail"
    },
    {
        "id": "TF011",
        "name": "GuardDuty detector disabled",
        "pattern": r'(aws_guardduty_detector[^}]*enable\s*=\s*false)',
        "severity": "HIGH",
        "risk_score": 75,
        "cwe": "CWE-778",
        "effort": "Quick",
        "recommendation": "Set enable = true on aws_guardduty_detector resources"
    },
    {
        "id": "TF012",
        "name": "Unrestricted egress",
        "pattern": r'egress\s*\{[^}]*0\.0\.0\.0/0',
        "severity": "MEDIUM",
        "risk_score": 50,
        "cwe": "CWE-284",
        "effort": "Medium",
        "recommendation": "Restrict egress rules to required destinations only"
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
                if re.search(check["pattern"], line, re.IGNORECASE):
                    findings.append({
                        "scanner": "Terraform",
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
            "scanner": "Terraform",
            "file": str(filepath),
            "line": 0,
            "check_id": "TF000",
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
    for path in Path(directory).rglob("*.tf"):
        findings.extend(scan_file(path, ignore_ids))
    return findings