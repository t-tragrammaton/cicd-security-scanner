# report.py
# Generates HTML, JSON, and SARIF reports from scanner findings.
# SARIF format is compatible with GitHub Security tab.

import json
import os
from datetime import datetime, timezone

SEVERITY_COLORS = {
    "CRITICAL": "#ff4444",
    "HIGH": "#ff8800",
    "MEDIUM": "#ffcc00",
    "LOW": "#4499ff"
}

SCANNER_COLORS = {
    "Terraform": "#7b61ff",
    "Python": "#3b82f6",
    "Dockerfile": "#06b6d4",
    "GitHub Actions": "#f59e0b"
}

EFFORT_COLORS = {
    "Quick": "#00cc44",
    "Medium": "#ffcc00",
    "Major": "#ff4444"
}

def generate_html_report(findings, output_path):
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    total = len(findings)
    critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    medium = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")

    rows = ""
    for f in findings:
        severity_color = SEVERITY_COLORS.get(f["severity"], "#aaaaaa")
        scanner_color = SCANNER_COLORS.get(f["scanner"], "#aaaaaa")
        effort_color = EFFORT_COLORS.get(f["effort"], "#aaaaaa")
        rows += f"""
        <tr>
            <td style="color: {scanner_color}; font-weight: bold;">{f["scanner"]}</td>
            <td><code>{f["file"]}:{f["line"]}</code></td>
            <td><span style="color: #888; font-size: 11px;">{f["check_id"]}</span> {f["check_name"]}</td>
            <td><code style="color: #ff9900; font-size: 12px;">{f["matched_line"][:80]}</code></td>
            <td style="color: {severity_color}; font-weight: bold;">{f["severity"]}</td>
            <td style="color: #888; font-size: 12px;">{f.get("cwe", "N/A")}</td>
            <td style="color: {effort_color}; font-size: 12px;">{f.get("effort", "N/A")}</td>
            <td style="font-size: 12px;">{f["recommendation"]}</td>
        </tr>
        """

    html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CI/CD Security Scanner Report</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: #0f0f0f;
            color: #e0e0e0;
            margin: 0;
            padding: 40px;
        }}
        h1 {{ color: #ffffff; font-size: 26px; margin-bottom: 4px; }}
        .timestamp {{ color: #888; font-size: 13px; margin-bottom: 40px; }}
        .summary {{
            display: flex;
            gap: 16px;
            margin-bottom: 24px;
            flex-wrap: wrap;
        }}
        .card {{
            background: #1a1a1a;
            border-radius: 8px;
            padding: 18px 28px;
            min-width: 100px;
            text-align: center;
        }}
        .card .number {{ font-size: 32px; font-weight: bold; }}
        .card .label {{ font-size: 12px; color: #888; margin-top: 4px; text-transform: uppercase; }}
        .total {{ color: #ffffff; }}
        .critical {{ color: #ff4444; }}
        .high {{ color: #ff8800; }}
        .medium {{ color: #ffcc00; }}
        .low {{ color: #4499ff; }}
        .filters {{
            display: flex;
            gap: 10px;
            margin-bottom: 24px;
            flex-wrap: wrap;
        }}
        .filter-btn {{
            padding: 8px 16px;
            border-radius: 6px;
            border: 1px solid #333;
            background: #1a1a1a;
            color: #e0e0e0;
            cursor: pointer;
            font-size: 13px;
        }}
        .filter-btn:hover {{ background: #222; }}
        .filter-btn.active {{ border-color: #666; background: #2a2a2a; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            background: #1a1a1a;
            border-radius: 8px;
            overflow: hidden;
            font-size: 13px;
        }}
        th {{
            background: #222;
            padding: 10px 12px;
            text-align: left;
            font-size: 11px;
            color: #888;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        td {{
            padding: 10px 12px;
            border-top: 1px solid #222;
            vertical-align: top;
        }}
        tr:hover td {{ background: #222; }}
        tr.hidden {{ display: none; }}
        code {{ font-family: monospace; }}
    </style>
</head>
<body>
    <h1>CI/CD Security Scanner Report</h1>
    <div class="timestamp">Generated: {timestamp}</div>

    <div class="summary">
        <div class="card"><div class="number total">{total}</div><div class="label">Total</div></div>
        <div class="card"><div class="number critical">{critical}</div><div class="label">Critical</div></div>
        <div class="card"><div class="number high">{high}</div><div class="label">High</div></div>
        <div class="card"><div class="number medium">{medium}</div><div class="label">Medium</div></div>
        <div class="card"><div class="number low">{low}</div><div class="label">Low</div></div>
    </div>

    <div class="filters">
        <button class="filter-btn active" onclick="filterAll()">All</button>
        <button class="filter-btn" onclick="filterScanner('Terraform')" style="color:#7b61ff;">Terraform</button>
        <button class="filter-btn" onclick="filterScanner('Python')" style="color:#3b82f6;">Python</button>
        <button class="filter-btn" onclick="filterScanner('Dockerfile')" style="color:#06b6d4;">Dockerfile</button>
        <button class="filter-btn" onclick="filterScanner('GitHub Actions')" style="color:#f59e0b;">GitHub Actions</button>
        <button class="filter-btn" onclick="filterSeverity('CRITICAL')" style="color:#ff4444;">Critical Only</button>
        <button class="filter-btn" onclick="filterSeverity('HIGH')" style="color:#ff8800;">High Only</button>
        <button class="filter-btn" onclick="filterEffort('Quick')" style="color:#00cc44;">Quick Fixes</button>
    </div>

    <table id="findings-table">
        <thead>
            <tr>
                <th>Scanner</th>
                <th>Location</th>
                <th>Check</th>
                <th>Matched Code</th>
                <th>Severity</th>
                <th>CWE</th>
                <th>Effort</th>
                <th>Recommendation</th>
            </tr>
        </thead>
        <tbody>{rows}</tbody>
    </table>

    <script>
        function filterAll() {{
            setActive(event.target);
            document.querySelectorAll('#findings-table tbody tr').forEach(r => r.classList.remove('hidden'));
        }}
        function filterScanner(scanner) {{
            setActive(event.target);
            document.querySelectorAll('#findings-table tbody tr').forEach(r => {{
                r.classList.toggle('hidden', r.cells[0].textContent !== scanner);
            }});
        }}
        function filterSeverity(severity) {{
            setActive(event.target);
            document.querySelectorAll('#findings-table tbody tr').forEach(r => {{
                r.classList.toggle('hidden', r.cells[4].textContent !== severity);
            }});
        }}
        function filterEffort(effort) {{
            setActive(event.target);
            document.querySelectorAll('#findings-table tbody tr').forEach(r => {{
                r.classList.toggle('hidden', r.cells[6].textContent !== effort);
            }});
        }}
        function setActive(btn) {{
            document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
        }}
    </script>
</body>
</html>
"""

    with open(output_path, "w") as f:
        f.write(html)
    print(f"  HTML report saved to {output_path}")


def generate_json_report(findings, output_path):
    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "total_findings": len(findings),
        "summary": {
            "CRITICAL": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
            "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "LOW": sum(1 for f in findings if f["severity"] == "LOW")
        },
        "findings": findings
    }
    with open(output_path, "w") as f:
        json.dump(report, f, indent=4, default=str)
    print(f"  JSON report saved to {output_path}")


def generate_sarif_report(findings, output_path):
    # SARIF 2.1.0 — compatible with GitHub Security tab
    severity_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note"
    }

    rules = {}
    for f in findings:
        if f["check_id"] not in rules:
            rules[f["check_id"]] = {
                "id": f["check_id"],
                "name": f["check_name"],
                "shortDescription": {"text": f["check_name"]},
                "fullDescription": {"text": f["recommendation"]},
                "helpUri": f"https://cwe.mitre.org/data/definitions/{f.get('cwe', 'N/A').replace('CWE-', '')}.html",
                "properties": {
                    "tags": [f["scanner"], f["severity"]],
                    "security-severity": str(f["risk_score"] / 10)
                }
            }

    results = []
    for f in findings:
        results.append({
            "ruleId": f["check_id"],
            "level": severity_map.get(f["severity"], "warning"),
            "message": {
                "text": f"{f['check_name']}: {f['recommendation']}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f["file"].replace("\\", "/")
                        },
                        "region": {
                            "startLine": max(1, f["line"])
                        }
                    }
                }
            ]
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CICD Security Scanner",
                        "version": "1.0.0",
                        "rules": list(rules.values())
                    }
                },
                "results": results
            }
        ]
    }

    with open(output_path, "w") as f:
        json.dump(sarif, f, indent=2)
    print(f"  SARIF report saved to {output_path}")