from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from jinja2 import Template

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>TIRscr Security Assessment Report - {{ project.project_name }}</title>
<style>
  body { font-family: Arial, sans-serif; color: #1f2937; margin: 36px; line-height: 1.5; }
  header { border-bottom: 3px solid #0f172a; padding-bottom: 12px; margin-bottom: 24px; }
  h1 { margin: 0; color: #0f172a; }
  .meta { font-size: 0.9rem; color: #475569; margin-top: 6px; }
  .banner { background: #fef3c7; border-left: 4px solid #d97706; padding: 10px 14px; margin: 16px 0; font-size: 0.9rem; }
  table { width: 100%; border-collapse: collapse; margin: 16px 0; }
  th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; font-size: 0.9rem; }
  th { background: #f1f5f9; }
  pre { background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 0.85rem; }
  .sev-Critical { color: #991b1b; font-weight: bold; }
  .sev-High { color: #c2410c; font-weight: bold; }
  .sev-Medium { color: #a16207; font-weight: bold; }
  .sev-Low { color: #1d4ed8; font-weight: bold; }
</style>
</head>
<body>
  <header>
    <h1>Staarken InfoSec â€” TIRscr Source Code Security Report</h1>
    <div class="meta">
      Project: <strong>{{ project.project_name }}</strong> |
      Report Type: <strong>{{ report_mode | upper }}</strong> |
      Generated (UTC): {{ generated_at }}
    </div>
  </header>

  <div class="banner">
    <strong>Operating Mode:</strong> {{ "OFFLINE (Local Cache)" if offline_mode else "ONLINE" }} |
    <strong>OSV DB Version:</strong> {{ db_metadata.osv_db_version }} (Updated: {{ db_metadata.osv_db_updated_at }}) |
    <strong>Rules Version:</strong> {{ db_metadata.semgrep_rules_version }}
  </div>

  <h2>1. Executive Summary & Severity Distribution</h2>
  <table>
    <tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Informational</th><th>Total</th></tr>
    <tr>
      <td>{{ severity_counts.get('Critical', 0) }}</td>
      <td>{{ severity_counts.get('High', 0) }}</td>
      <td>{{ severity_counts.get('Medium', 0) }}</td>
      <td>{{ severity_counts.get('Low', 0) }}</td>
      <td>{{ severity_counts.get('Informational', 0) }}</td>
      <td><strong>{{ findings | length }}</strong></td>
    </tr>
  </table>

  <h2>2. Project Technology Profile</h2>
  <p><strong>Files Scanned:</strong> {{ project.total_files }} | <strong>Lines of Code:</strong> {{ project.total_loc }} | <strong>Dependencies Inventoried:</strong> {{ dependencies_count }}</p>
  <p><strong>Languages:</strong> {{ project.languages }}</p>
  <p><strong>Frameworks:</strong> {{ project.frameworks | join(', ') if project.frameworks else 'None auto-detected' }}</p>

  {% if report_mode == 'technical' %}
  <h2>3. Detailed Technical Findings</h2>
  {% for f in findings %}
  <div style="border:1px solid #cbd5e1; padding:12px; margin-bottom:16px;">
    <h3>[{{ f.finding_id }}] {{ f.vulnerability_name }} â€” <span class="sev-{{ f.severity }}">{{ f.severity }}</span></h3>
    <p><strong>Location:</strong> {{ f.affected_file }}:{{ f.line_start }}-{{ f.line_end }} | <strong>CWE:</strong> {{ f.cwe }} | <strong>OWASP:</strong> {{ f.owasp_mapping }}</p>
    <p><strong>Status:</strong> {{ f.validation_status }} / {{ f.remediation_status }} | <strong>Confidence:</strong> {{ f.confidence }}</p>
    <pre>{{ f.code_snippet }}</pre>
    <p><strong>Description:</strong> {{ f.description }}</p>
    <p><strong>Impact:</strong> {{ f.impact }}</p>
    <p><strong>Remediation:</strong> {{ f.recommendation }}</p>
  </div>
  {% endfor %}
  {% endif %}
</body>
</html>
"""


def export_reports(scan_result: Dict[str, Any], out_dir: Path, report_mode: str = "technical") -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()
    findings = scan_result.get("findings", [])
    severity_counts = Counter(f["severity"] for f in findings)
    outputs: Dict[str, str] = {}

    # 1. JSON
    json_path = out_dir / "tirscr_report.json"
    json_path.write_text(json.dumps(scan_result, indent=2), encoding="utf-8")
    outputs["json"] = str(json_path)

    # 2. CSV
    csv_path = out_dir / "tirscr_findings.csv"
    fieldnames = [
        "finding_id", "vulnerability_name", "severity", "cwe", "owasp_mapping",
        "affected_file", "line_start", "line_end", "confidence",
        "validation_status", "remediation_status", "source_engine",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(findings)
    outputs["csv"] = str(csv_path)

    # 3. SARIF 2.1.0
    sarif_path = out_dir / "tirscr_report.sarif"
    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TIRscr",
                        "organization": "Staarken InfoSec",
                        "version": "0.3.0",
                    }
                },
                "results": [
                    {
                        "ruleId": f.get("rule_id") or f["finding_id"],
                        "message": {"text": f["description"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["affected_file"]},
                                    "region": {"startLine": f["line_start"], "endLine": f["line_end"]},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
    sarif_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    outputs["sarif"] = str(sarif_path)

    # 4. CycloneDX SBOM
    if scan_result.get("sbom"):
        sbom_path = out_dir / "sbom.cdx.json"
        sbom_path.write_text(json.dumps(scan_result["sbom"], indent=2), encoding="utf-8")
        outputs["sbom"] = str(sbom_path)

    # 5. HTML
    html_str = Template(HTML_TEMPLATE).render(
        project=scan_result["project"],
        offline_mode=scan_result["offline_mode"],
        db_metadata=scan_result["db_metadata"],
        findings=findings,
        dependencies_count=scan_result.get("dependencies_count", 0),
        severity_counts=dict(severity_counts),
        report_mode=report_mode,
        generated_at=generated_at,
    )
    html_path = out_dir / f"tirscr_report_{report_mode}.html"
    html_path.write_text(html_str, encoding="utf-8")
    outputs["html"] = str(html_path)

    # 6. PDF (WeasyPrint when native libraries are present)
    try:
        from weasyprint import HTML  # type: ignore

        pdf_path = out_dir / f"tirscr_report_{report_mode}.pdf"
        HTML(string=html_str).write_pdf(str(pdf_path))
        outputs["pdf"] = str(pdf_path)
    except Exception:
        outputs["pdf"] = "skipped (install WeasyPrint + Cairo/Pango system libs or run inside Docker worker)"

    return outputs