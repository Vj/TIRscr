from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.core.config import settings
from app.db.session import get_db
from app.engines.reporter import export_reports
from app.engines.sbom import generate_cyclonedx_vex
from app.models.entities import Assessment, User
from app.services.compliance import map_cwe_to_compliance, summarize_compliance
from app.services.retest import compare_assessments

router = APIRouter(prefix="/api/v1", tags=["Report Downloads & Regeneration"])

MEDIA_TYPES = {
    "html": "text/html",
    "pdf": "application/pdf",
    "json": "application/json",
    "csv": "text/csv",
    "sarif": "application/sarif+json",
    "sbom": "application/vnd.cyclonedx+json",
    "spdx": "application/spdx+json",
    "vex": "application/vnd.cyclonedx+json",
}


class ReportRegenerateRequest(BaseModel):
    report_mode: str = Field(default="technical", pattern="^(technical|executive)$")
    client_name: Optional[str] = None
    assessor_name: Optional[str] = None
    scope: Optional[str] = None
    methodology: Optional[str] = None
    conclusion: Optional[str] = None
    baseline_assessment_id: Optional[int] = None


@router.get("/assessments/{assessment_id}/reports")
def list_assessment_reports(
    assessment_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    verify_project_access(db, user, assessment.project_id)

    stored = assessment.report_paths_json or {}
    available: dict[str, dict] = {}
    for fmt in MEDIA_TYPES:
        raw_path = stored.get(fmt)
        exists = bool(raw_path and not str(raw_path).startswith("skipped") and Path(raw_path).exists())
        available[fmt] = {
            "available": exists,
            "filename": Path(raw_path).name if exists else None,
            "note": raw_path if not exists and raw_path else None,
        }
    return {"assessment_id": assessment_id, "formats": available}


@router.post("/assessments/{assessment_id}/reports/regenerate")
def regenerate_assessment_reports(
    assessment_id: int,
    req: ReportRegenerateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Regenerate branded HTML/PDF/JSON/CSV/SARIF/VEX reports using live triaged findings & optional retest diff."""
    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    project = verify_project_access(db, user, assessment.project_id, require_write=True)

    retest_diff = None
    if req.baseline_assessment_id is not None:
        base = db.get(Assessment, req.baseline_assessment_id)
        if not base or base.project_id != assessment.project_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Baseline assessment not found in this project.")
        retest_diff = compare_assessments(base.findings, assessment.findings)

    findings_dicts = []
    for f in assessment.findings:
        findings_dicts.append({
            "finding_id": f.finding_ref,
            "vulnerability_name": f.vulnerability_name,
            "severity": f.severity,
            "cwe": f.cwe,
            "owasp_mapping": f.owasp_mapping,
            "affected_file": f.affected_file,
            "line_start": f.line_start,
            "line_end": f.line_end,
            "code_snippet": f.code_snippet,
            "description": f.description,
            "impact": f.impact,
            "attack_scenario": f.attack_scenario,
            "recommendation": f.recommendation,
            "confidence": f.confidence,
            "validation_status": f.validation_status,
            "remediation_status": f.remediation_status,
            "source_engine": f.source_engine,
            "rule_id": f.rule_id,
            "manual_notes": f.manual_notes,
            "compliance": map_cwe_to_compliance(f.cwe),
        })

    stored = assessment.report_paths_json or {}
    sbom_doc = {}
    if stored.get("sbom") and Path(stored["sbom"]).exists():
        sbom_doc = json.loads(Path(stored["sbom"]).read_text(encoding="utf-8"))
    surface_doc = {}
    if stored.get("attack_surface") and Path(stored["attack_surface"]).exists():
        surface_doc = json.loads(Path(stored["attack_surface"]).read_text(encoding="utf-8"))

    vex_doc = generate_cyclonedx_vex(sbom_doc, findings_dicts, project_name=project.name)
    scan_payload = {
        "project": {
            "project_name": project.name,
            "total_files": assessment.total_files,
            "total_loc": assessment.total_loc,
            "languages": assessment.languages_json or {},
            "frameworks": assessment.frameworks_json or [],
        },
        "offline_mode": assessment.offline_mode,
        "db_metadata": assessment.db_metadata_json or settings.load_db_metadata(),
        "dependencies_count": len(sbom_doc.get("components", [])),
        "sbom": sbom_doc or None,
        "vex": vex_doc,
        "attack_surface": surface_doc,
        "compliance_summary": summarize_compliance(findings_dicts),
        "findings": findings_dicts,
    }

    out_dir = settings.report_dir / f"project_{project.id}" / f"assessment_{assessment.id}"
    report_paths = export_reports(
        scan_payload,
        out_dir,
        report_mode=req.report_mode,
        report_metadata={
            "client_name": req.client_name or project.client.name,
            "assessor_name": req.assessor_name or user.full_name,
            "scope": req.scope,
            "methodology": req.methodology,
            "conclusion": req.conclusion,
            "retest_diff": retest_diff,
        },
    )
    assessment.report_paths_json = report_paths
    db.commit()

    record_audit_log(
        db,
        actor=user.username,
        action="report.regenerate",
        resource_type="assessment",
        resource_id=assessment.id,
        details={"report_mode": req.report_mode, "baseline_assessment_id": req.baseline_assessment_id},
    )
    return {"assessment_id": assessment.id, "report_mode": req.report_mode, "reports": report_paths}


@router.get("/assessments/{assessment_id}/reports/{fmt}")
def download_assessment_report(
    assessment_id: int,
    fmt: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    fmt_key = fmt.lower()
    if fmt_key not in MEDIA_TYPES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported report format.")

    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    verify_project_access(db, user, assessment.project_id)

    raw_path = (assessment.report_paths_json or {}).get(fmt_key)
    if not raw_path or str(raw_path).startswith("skipped") or not Path(raw_path).exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report format '{fmt_key}' is not generated for this assessment.",
        )

    file_path = Path(raw_path)
    record_audit_log(
        db,
        actor=user.username,
        action="report.download",
        resource_type="assessment",
        resource_id=assessment_id,
        details={"format": fmt_key, "filename": file_path.name},
    )
    return FileResponse(
        path=file_path,
        media_type=MEDIA_TYPES[fmt_key],
        filename=file_path.name,
    )