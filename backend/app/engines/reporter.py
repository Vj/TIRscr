from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from jinja2 import Template

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>TIRscr Security Assessment Report - {{ project.project_name }}</title>
<style>
  @page { size: A4; margin: 20mm 16mm; @bottom-right { content: "Staarken InfoSec Ã¢â‚¬â€ Confidential | Page " counter(page); font-size: 8pt; color: #64748b; } }
  body { font-family: Arial, sans-serif; color: #1f2937; margin: 32px; line-height: 1.5; }
  .cover { background: #0f172a; color: #f8fafc; padding: 48px 40px; border-radius: 8px; margin-bottom: 32px; page-break-after: always; }
  .cover-tag { color: #38bdf8; text-transform: uppercase; letter-spacing: 2px; font-size: 0.85rem; font-weight: bold; }
  .cover h1 { margin: 14px 0 8px; font-size: 2rem; color: #ffffff; }
  .cover p { color: #cbd5e1; margin: 6px 0; }
  .cover-meta { margin-top: 28px; border-top: 1px solid #334155; padding-top: 18px; font-size: 0.92rem; }
  .banner { background: #fef3c7; border-left: 4px solid #d97706; padding: 10px 14px; margin: 16px 0; font-size: 0.9rem; }
  .banner-stale { background: #fee2e2; border-left: 5px solid #dc2626; color: #7f1d1d; padding: 12px 14px; margin: 16px 0; font-size: 0.92rem; }
  h2 { color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; margin-top: 28px; }
  table { width: 100%; border-collapse: collapse; margin: 14px 0; }
  th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; font-size: 0.86rem; }
  th { background: #f1f5f9; }
  pre { background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 0.82rem; }
  .sev-Critical { color: #991b1b; font-weight: bold; }
  .sev-High { color: #c2410c; font-weight: bold; }
  .sev-Medium { color: #a16207; font-weight: bold; }
  .sev-Low { color: #1d4ed8; font-weight: bold; }
  .tag-fixed { color: #15803d; font-weight: bold; }
  .tag-open { color: #c2410c; font-weight: bold; }
  .tag-new { color: #991b1b; font-weight: bold; }
</style>
</head>
<body>
  <section class="cover">
    <div class="cover-tag">Staarken InfoSec Ã¢â‚¬â€ Confidential Security Deliverable</div>
    <h1>Source Code Security Assessment Report</h1>
    <p>Prepared using <strong>TIRscr</strong> (Threat Intelligence &amp; Review Ã¢â‚¬â€ Source Code Review)</p>
    <div class="cover-meta">
      <div><strong>Client:</strong> {{ meta.client_name }}</div>
      <div><strong>Application / Project:</strong> {{ project.project_name }}</div>
      <div><strong>Report Edition:</strong> {{ report_mode | upper }}</div>
      <div><strong>Lead Assessor:</strong> {{ meta.assessor_name }}</div>
      <div><strong>Assessment Date (UTC):</strong> {{ generated_at }}</div>
      <div><strong>Classification:</strong> Confidential Ã¢â‚¬â€ Client Distribution Only</div>
    </div>
  </section>

  <div class="banner">
    <strong>Operating Mode:</strong> {{ "OFFLINE (Local Cache)" if offline_mode else "ONLINE" }} |
    <strong>OSV DB Version:</strong> {{ db_metadata.osv_db_version }} (Updated: {{ db_metadata.osv_db_updated_at }}) |
    <strong>Rules Version:</strong> {{ db_metadata.semgrep_rules_version }}
  </div>

  {% if db_metadata.is_stale %}
  <div class="banner-stale">
    <strong>STALE VULNERABILITY DATABASE WARNING:</strong> {{ db_metadata.stale_warning }}
    Import a freshly signed offline intelligence bundle before issuing final client sign-off.
  </div>
  {% endif %}

  <h2>1. Assessment Scope &amp; Methodology</h2>
  <p><strong>Scope:</strong> {{ meta.scope }}</p>
  <p><strong>Methodology:</strong> {{ meta.methodology }}</p>

  <h2>2. Executive Summary &amp; Severity Distribution</h2>
  <table>
    <tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Informational</th><th>Total</th></tr>
    <tr>
      <td class="sev-Critical">{{ severity_counts.get('Critical', 0) }}</td>
      <td class="sev-High">{{ severity_counts.get('High', 0) }}</td>
      <td class="sev-Medium">{{ severity_counts.get('Medium', 0) }}</td>
      <td class="sev-Low">{{ severity_counts.get('Low', 0) }}</td>
      <td>{{ severity_counts.get('Informational', 0) }}</td>
      <td><strong>{{ findings | length }}</strong></td>
    </tr>
  </table>

  <h2>3. Technology Profile, Dependencies &amp; License Compliance</h2>
  <p>
    <strong>Files Scanned:</strong> {{ project.total_files }} |
    <strong>Lines of Code:</strong> {{ project.total_loc }} |
    <strong>Dependencies Inventoried:</strong> {{ dependencies_count }} |
    <strong>Copyleft License Alerts:</strong> {{ license_compliance.copyleft_risk_count }} |
    <strong>Extracted Entry Points:</strong> {{ attack_surface.total_endpoints }} ({{ attack_surface.endpoints_without_visible_auth }} without visible auth)
  </p>
  <p><strong>Languages:</strong> {{ project.languages }}</p>
  <p><strong>Frameworks:</strong> {{ project.frameworks | join(', ') if project.frameworks else 'None auto-detected' }}</p>

  {% if license_compliance.copyleft_risks %}
  <table>
    <tr><th>Component</th><th>Version</th><th>License</th><th>Compliance Note</th></tr>
    {% for lic in license_compliance.copyleft_risks %}
    <tr>
      <td><strong>{{ lic.component }}</strong></td>
      <td>{{ lic.version }}</td>
      <td><strong>{{ lic.license }}</strong></td>
      <td>{{ lic.risk }}</td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}

  {% if compliance_summary and compliance_summary.frameworks %}
  <h2>4. Regulatory &amp; Standards Compliance Impact</h2>
  <table>
    <tr><th>Framework</th><th>Impacted Controls</th></tr>
    {% for std, items in compliance_summary.frameworks.items() %}
    <tr>
      <td><strong>{{ std | upper }}</strong></td>
      <td>{% for item in items %}{{ item.control }} ({{ item.finding_count }}){% if not loop.last %}; {% endif %}{% endfor %}</td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}

  {% if retest_diff %}
  <h2>5. Retesting &amp; Remediation Status</h2>
  <table>
    <tr><th>Fixed Since Baseline</th><th>Still Outstanding</th><th>Newly Introduced</th></tr>
    <tr>
      <td class="tag-fixed">{{ retest_diff.summary.fixed_count }}</td>
      <td class="tag-open">{{ retest_diff.summary.outstanding_count }}</td>
      <td class="tag-new">{{ retest_diff.summary.new_count }}</td>
    </tr>
  </table>
  {% if retest_diff.fixed %}
  <p><strong>Verified Fixed:</strong> {% for x in retest_diff.fixed %}{{ x.vulnerability_name }} ({{ x.affected_file }}){% if not loop.last %}; {% endif %}{% endfor %}</p>
  {% endif %}
  {% if retest_diff.outstanding %}
  <p><strong>Still Outstanding:</strong> {% for x in retest_diff.outstanding %}{{ x.vulnerability_name }} ({{ x.affected_file }}){% if not loop.last %}; {% endif %}{% endfor %}</p>
  {% endif %}
  {% endif %}

  {% if report_mode == 'technical' %}
  <h2>6. Detailed Technical Findings</h2>
  {% for f in findings %}
  <div style="border:1px solid #cbd5e1; padding:12px; margin-bottom:16px; page-break-inside: avoid;">
    <h3>[{{ f.finding_id }}] {{ f.vulnerability_name }} Ã¢â‚¬â€ <span class="sev-{{ f.severity }}">{{ f.severity }}</span></h3>
    <p><strong>Location:</strong> {{ f.affected_file }}:{{ f.line_start }}-{{ f.line_end }} | <strong>CWE:</strong> {{ f.cwe }} | <strong>OWASP:</strong> {{ f.owasp_mapping }} | <strong>Engine:</strong> {{ f.source_engine }}</p>
    <p><strong>Validation:</strong> {{ f.validation_status }} | <strong>Remediation:</strong> {{ f.remediation_status }} | <strong>Confidence:</strong> {{ f.confidence }}</p>
    <pre>{{ f.code_snippet }}</pre>
    <p><strong>Description:</strong> {{ f.description }}</p>
    <p><strong>Impact:</strong> {{ f.impact }}</p>
    <p><strong>Attack Scenario:</strong> {{ f.attack_scenario }}</p>
    <p><strong>Remediation:</strong> {{ f.recommendation }}</p>
  </div>
  {% endfor %}

  {% if attack_surface.endpoints %}
  <h2>7. Extracted API &amp; Web Entry Points</h2>
  <table>
    <tr><th>Framework</th><th>Method</th><th>Route</th><th>Auth Detected</th><th>Location</th></tr>
    {% for ep in attack_surface.endpoints %}
    <tr>
      <td>{{ ep.framework }}</td>
      <td><strong>{{ ep.method }}</strong></td>
      <td><code>{{ ep.path }}</code></td>
      <td>{{ "Yes (" + ep.auth_hint + ")" if ep.auth_detected else "No visible auth" }}</td>
      <td><code>{{ ep.file }}:{{ ep.line }}</code></td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}
  {% endif %}

  <h2>Conclusion &amp; Next Steps</h2>
  <p>{{ meta.conclusion }}</p>
</body>
</html>
"""


def export_reports(
    scan_result: Dict[str, Any],
    out_dir: Path,
    report_mode: str = "technical",
    report_metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()
    findings = scan_result.get("findings", [])
    severity_counts = Counter(f["severity"] for f in findings)
    attack_surface = scan_result.get("attack_surface") or {"total_endpoints": 0, "endpoints_without_visible_auth": 0, "endpoints": []}
    compliance_summary = scan_result.get("compliance_summary") or {"mapped_findings_count": 0, "frameworks": {}}
    license_compliance = scan_result.get("license_compliance") or {"total_components": 0, "licensed_components": 0, "copyleft_risk_count": 0, "copyleft_risks": []}

    rm = report_metadata or {}
    meta = {
        "client_name": rm.get("client_name") or "Authorized Client",
        "assessor_name": rm.get("assessor_name") or "Staarken InfoSec Assessment Team",
        "scope": rm.get("scope") or f"Automated & assisted source code review of {scan_result['project'].get('project_name', 'target application')}.",
        "methodology": rm.get("methodology")
        or "Hybrid Static Application Security Testing (AST/Taint SAST), Secrets Scanning, Software Composition Analysis (SCA/SBOM/VEX), Configuration/IaC Review, and Manual Consultant Verification mapped to CWE, OWASP Top 10/ASVS/MASVS, PCI DSS v4.0, ISO 27001, DPDP 2025, and RBI DPSC.",
        "conclusion": rm.get("conclusion")
        or "Prioritize remediation of all Critical and High findings, rotate any exposed credentials immediately, upgrade vulnerable third-party dependencies, and submit the remediated build for verification retesting.",
    }
    retest_diff = rm.get("retest_diff")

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
                        "version": "1.5.0",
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

    # 4. CycloneDX SBOM & VEX
    if scan_result.get("sbom"):
        sbom_path = out_dir / "sbom.cdx.json"
        sbom_path.write_text(json.dumps(scan_result["sbom"], indent=2), encoding="utf-8")
        outputs["sbom"] = str(sbom_path)

    if scan_result.get("spdx"):
        spdx_path = out_dir / "sbom.spdx.json"
        spdx_path.write_text(json.dumps(scan_result["spdx"], indent=2), encoding="utf-8")
        outputs["spdx"] = str(spdx_path)

    if scan_result.get("vex"):
        vex_path = out_dir / "vex.cdx.json"
        vex_path.write_text(json.dumps(scan_result["vex"], indent=2), encoding="utf-8")
        outputs["vex"] = str(vex_path)

    # 5. Attack Surface & Compliance JSON artifacts
    surface_path = out_dir / "attack_surface.json"
    surface_path.write_text(json.dumps(attack_surface, indent=2), encoding="utf-8")
    outputs["attack_surface"] = str(surface_path)

    comp_path = out_dir / "compliance_summary.json"
    comp_path.write_text(json.dumps(compliance_summary, indent=2), encoding="utf-8")
    outputs["compliance"] = str(comp_path)

    # 6. Branded HTML
    html_str = Template(HTML_TEMPLATE).render(
        project=scan_result["project"],
        offline_mode=scan_result["offline_mode"],
        db_metadata=scan_result["db_metadata"],
        findings=findings,
        dependencies_count=scan_result.get("dependencies_count", 0),
        license_compliance=license_compliance,
        attack_surface=attack_surface,
        compliance_summary=compliance_summary,
        severity_counts=dict(severity_counts),
        report_mode=report_mode,
        meta=meta,
        retest_diff=retest_diff,
        generated_at=generated_at,
    )
    html_path = out_dir / f"tirscr_report_{report_mode}.html"
    html_path.write_text(html_str, encoding="utf-8")
    outputs["html"] = str(html_path)

    # 7. Branded PDF (WeasyPrint when native Cairo/Pango libs are present)
    try:
        from weasyprint import HTML  # type: ignore

        pdf_path = out_dir / f"tirscr_report_{report_mode}.pdf"
        HTML(string=html_str).write_pdf(str(pdf_path))
        outputs["pdf"] = str(pdf_path)
    except Exception:
        outputs["pdf"] = "skipped (install WeasyPrint + Cairo/Pango system libs or run inside Docker worker)"

    return outputs