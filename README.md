# CI/CD Security Scanner

A static analysis security scanner for CI/CD pipelines. Scans Terraform, Python, Dockerfile, and GitHub Actions files for security misconfigurations before they reach production. Outputs HTML, JSON, and SARIF reports compatible with the GitHub Security tab.

## What it scans

### Terraform (12 checks)
Hardcoded credentials, public S3 buckets, unrestricted ingress, wildcard IAM actions, unencrypted RDS, publicly accessible databases, HTTP listeners, disabled CloudTrail, disabled GuardDuty, and more.

### Python (15 checks)
Hardcoded passwords and API keys, hardcoded AWS credentials, eval() and exec() usage, shell=True subprocess calls, disabled SSL verification, pickle deserialization, weak hash algorithms MD5 and SHA1, SQL injection patterns, insecure random number generation, and more.

### Dockerfile (15 checks)
Running as root, no USER instruction, latest image tags, hardcoded secrets in ENV and ARG, curl and wget piped to shell, exposed SSH and database ports, COPY without dockerignore, missing HEALTHCHECK, unversioned apt-get packages, and more.

### GitHub Actions (12 checks)
Hardcoded secrets, unpinned action versions, write-all permissions, pull_request_target misuse, secrets echoed to logs, self-hosted runners on public repos, unsanitized GitHub context in run steps, hardcoded AWS credentials, and more.

## Features

- Severity filtering — report only findings above a threshold
- Build gate — exits with non-zero code to fail CI pipelines on critical findings
- Baseline comparison — only report new findings vs last scan
- .scannerignore — suppress false positives by rule ID
- CWE references on every finding
- Remediation effort estimates Quick, Medium, or Major
- Interactive HTML report with filters by scanner, severity, and effort
- SARIF output compatible with GitHub Security tab
- JSON output for pipeline integration

## How to run it

Clone the repo and scan a directory:

    git clone https://github.com/t-tragrammaton/cicd-security-scanner.git
    cd cicd-security-scanner
    python main.py --directory /path/to/your/project

Scan with minimum HIGH severity:

    python main.py --directory . --severity HIGH

Fail build only on CRITICAL findings:

    python main.py --directory . --fail-on CRITICAL

Compare against previous baseline:

    python main.py --directory . --baseline output/baseline.json

Run specific scanners only:

    python main.py --directory . --scanners terraform python

## Suppress false positives

Create a .scannerignore file in your project root with one rule ID per line:

    TF008
    DF012

## Output formats

| Format | File | Use |
|---|---|---|
| HTML | scanner_report.html | Human review with interactive filters |
| JSON | scanner_report.json | Pipeline integration and automation |
| SARIF | scanner_report.sarif | GitHub Security tab upload |
| Baseline | baseline.json | Next scan comparison |

## GitHub Actions integration

Add this step to your workflow to block PRs with critical findings:

    - name: Security Scan
      run: python main.py --directory . --fail-on CRITICAL --severity HIGH

Upload SARIF to the GitHub Security tab:

    - name: Upload SARIF
      uses: github/codeql-action/upload-sarif@v2
      with:
        sarif_file: output/scanner_report.sarif

## Status

- [x] Terraform scanner (12 checks)
- [x] Python scanner (15 checks)
- [x] Dockerfile scanner (15 checks)
- [x] GitHub Actions scanner (12 checks)
- [x] HTML report with interactive filters
- [x] SARIF output for GitHub Security tab
- [x] JSON report for pipeline integration
- [x] Build gate with configurable exit codes
- [x] Baseline comparison for new-findings-only mode
- [x] .scannerignore for false positive suppression
- [x] CWE references and remediation effort estimates
- [ ] Kubernetes manifest scanning
- [ ] CloudFormation scanning
- [ ] Auto-fix mode for Quick effort findings