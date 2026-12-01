from __future__ import annotations

import re
import shutil
import uuid
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.core.config import settings
from app.core.security import ArchiveSecurityError, safe_extract_zip
from app.db.session import get_db
from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.engines.reporter import export_reports
from app.models.entities import Assessment, FindingHistory, FindingRecord, User
from app.services.retest import compare_assessments, compute_finding_fingerprint

router = APIRouter(prefix="/api/v1", tags=["Assessments, Findings & Retesting"])
orchestrator = ScanOrchestrator()

SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


class LocalAssessmentRequest(BaseModel):
    directory_path: str
    offline_mode: bool = True
    report_mode: str = Field(default="technical", pattern="^(technical|executive)$")
    enable_sast: bool = True
    enable_secrets: bool = True
    enable_sca: bool = True
    enable_iac: bool = True
    enable_mobile: bool = True
    enable_cicd_ai: bool = True
    extra_excludes: List[str] = Field(default_factory=list)


class FindingUpdateRequest(BaseModel):
    severity: Optional[str] = Field(default=None, pattern="^(Critical|High|Medium|Low|Informational)$")
    validation_status: Optional[str] = Field(default=None, pattern="^(Potential|Confirmed|False Positive)$")
    remediation_status: Optional[str] = Field(default=None, pattern="^(Open|Fixed|Accepted Risk|Retested)$")
    assigned_to: Optional[str] = None
    manual_notes: Optional[str] = None
    poc_template: Optional[str] = None
    comment: Optional[str] = None


def _parse_excludes_csv(raw: str | None) -> List[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _persist_scan_result(
    db: Session,
    *,
    project_id: int,
    actor: str,
    source_type: str,
    source_label: str,
    scan_result: dict,
    report_mode: str,
) -> dict:
    proj_meta = scan_result["project"]
    assessment = Assessment(
        project_id=project_id,
        created_by=actor,
        source_type=source_type,
        source_label=source_label,
        offline_mode=scan_result["offline_mode"],
        status="completed",
        total_files=proj_meta["total_files"],
        total_loc=proj_meta["total_loc"],
        languages_json=proj_meta["languages"],
        frameworks_json=proj_meta["frameworks"],
        db_metadata_json=scan_result["db_metadata"],
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)

    for f in scan_result.get("findings", []):
        fp = compute_finding_fingerprint(
            rule_id=f.get("rule_id"),
            vulnerability_name=f["vulnerability_name"],
            affected_file=f["affected_file"],
            code_snippet=f["code_snippet"],
        )
        db.add(
            FindingRecord(
                assessment_id=assessment.id,
                finding_ref=f["finding_id"],
                fingerprint=fp,
                vulnerability_name=f["vulnerability_name"],
                severity=f["severity"],
                cwe=f["cwe"],
                owasp_mapping=f["owasp_mapping"],
                affected_file=f["affected_file"],
                line_start=f["line_start"],
                line_end=f["line_end"],
                code_snippet=f["code_snippet"],
                description=f["description"],
                impact=f["impact"],
                attack_scenario=f["attack_scenario"],
                recommendation=f["recommendation"],
                confidence=f.get("confidence", "Medium"),
                validation_status=f.get("validation_status", "Potential"),
                remediation_status=f.get("remediation_status", "Open"),
                source_engine=f.get("source_engine", "TIRscr"),
                rule_id=f.get("rule_id"),
                is_secret=f.get("is_secret", False),
            )
        )

    out_dir = settings.report_dir / f"project_{project_id}" / f"assessment_{assessment.id}"
    report_paths = export_reports(scan_result, out_dir, report_mode=report_mode)
    assessment.report_paths_json = report_paths
    db.commit()

    record_audit_log(
        db,
        actor=actor,
        action="assessment.run",
        resource_type="assessment",
        resource_id=assessment.id,
        details={
            "project_id": project_id,
            "source_type": source_type,
            "offline_mode": assessment.offline_mode,
            "findings_count": len(scan_result.get("findings", [])),
        },
    )

    return {
        "assessment_id": assessment.id,
        "project_id": project_id,
        "offline_mode": assessment.offline_mode,
        "db_metadata": assessment.db_metadata_json,
        "total_files": assessment.total_files,
        "total_loc": assessment.total_loc,
        "languages": assessment.languages_json,
        "frameworks": assessment.frameworks_json,
        "findings_count": len(scan_result.get("findings", [])),
        "reports": report_paths,
    }


@router.post("/projects/{project_id}/assessments/local", status_code=status.HTTP_201_CREATED)
def run_project_local_assessment(
    project_id: int,
    req: LocalAssessmentRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    verify_project_access(db, user, project_id, require_write=True)
    target = Path(req.directory_path)
    if not target.exists() or not target.is_dir():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target directory does not exist.")

    opts = ScanOptions(
        offline_mode=req.offline_mode,
        enable_sast=req.enable_sast,
        enable_secrets=req.enable_secrets,
        enable_sca=req.enable_sca,
        enable_iac=req.enable_iac,
        enable_mobile=req.enable_mobile,
        enable_cicd_ai=req.enable_cicd_ai,
        extra_excludes=req.extra_excludes,
    )
    scan_result = orchestrator.run_scan(target, opts)
    return _persist_scan_result(
        db,
        project_id=project_id,
        actor=user.username,
        source_type="local_dir",
        source_label=target.name,
        scan_result=scan_result,
        report_mode=req.report_mode,
    )


@router.post("/projects/{project_id}/assessments/upload-zip", status_code=status.HTTP_201_CREATED)
async def run_project_zip_assessment(
    project_id: int,
    file: UploadFile = File(...),
    offline_mode: bool = Form(True),
    report_mode: str = Form("technical"),
    enable_sast: bool = Form(True),
    enable_secrets: bool = Form(True),
    enable_sca: bool = Form(True),
    enable_iac: bool = Form(True),
    enable_mobile: bool = Form(True),
    enable_cicd_ai: bool = Form(True),
    extra_excludes: str = Form(""),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    verify_project_access(db, user, project_id, require_write=True)
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .zip archives are accepted.")

    raw_bytes = await file.read()
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Archive exceeds size limit.")

    run_token = uuid.uuid4().hex[:12]
    work_dir = settings.workspace_dir / f"proj_{project_id}_{run_token}"
    extract_dir = work_dir / "src"
    zip_path = work_dir / "upload.zip"
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        zip_path.write_bytes(raw_bytes)
        safe_extract_zip(zip_path, extract_dir)
        zip_path.unlink(missing_ok=True)
    except ArchiveSecurityError as exc:
        shutil.rmtree(work_dir, ignore_errors=True)
        record_audit_log(
            db,
            actor=user.username,
            action="assessment.malicious_archive_blocked",
            resource_type="project",
            resource_id=project_id,
            status_label="blocked",
            details={"filename": file.filename, "reason": str(exc)},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    opts = ScanOptions(
        offline_mode=offline_mode,
        enable_sast=enable_sast,
        enable_secrets=enable_secrets,
        enable_sca=enable_sca,
        enable_iac=enable_iac,
        enable_mobile=enable_mobile,
        enable_cicd_ai=enable_cicd_ai,
        extra_excludes=_parse_excludes_csv(extra_excludes),
    )
    scan_result = orchestrator.run_scan(extract_dir, opts)
    return _persist_scan_result(
        db,
        project_id=project_id,
        actor=user.username,
        source_type="zip_upload",
        source_label=file.filename,
        scan_result=scan_result,
        report_mode=report_mode,
    )


@router.post("/projects/{project_id}/assessments/upload-file", status_code=status.HTTP_201_CREATED)
async def run_project_single_file_assessment(
    project_id: int,
    file: UploadFile = File(...),
    offline_mode: bool = Form(True),
    report_mode: str = Form("technical"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Analyze an individual source code or configuration file (SOW Section 3.1)."""
    verify_project_access(db, user, project_id, require_write=True)
    raw_name = Path(file.filename or "snippet.py").name
    safe_name = SAFE_FILENAME_RE.sub("_", raw_name)[:160] or "snippet.py"

    blob = await file.read()
    if not blob:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(blob) > settings.max_upload_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File exceeds upload size limit.")

    run_token = uuid.uuid4().hex[:12]
    work_dir = settings.workspace_dir / f"proj_{project_id}_{run_token}"
    src_dir = work_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / safe_name).write_bytes(blob)

    scan_result = orchestrator.run_scan(src_dir, ScanOptions(offline_mode=offline_mode))
    return _persist_scan_result(
        db,
        project_id=project_id,
        actor=user.username,
        source_type="single_file",
        source_label=safe_name,
        scan_result=scan_result,
        report_mode=report_mode,
    )


@router.get("/projects/{project_id}/assessments")
def list_project_assessments(
    project_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    verify_project_access(db, user, project_id)
    rows = (
        db.query(Assessment)
        .filter(Assessment.project_id == project_id)
        .order_by(Assessment.created_at.desc())
        .all()
    )
    return [
        {
            "id": a.id,
            "source_type": a.source_type,
            "source_label": a.source_label,
            "offline_mode": a.offline_mode,
            "status": a.status,
            "total_files": a.total_files,
            "total_loc": a.total_loc,
            "languages": a.languages_json,
            "frameworks": a.frameworks_json,
            "created_by": a.created_by,
            "created_at": a.created_at.isoformat(),
            "findings_count": len(a.findings),
        }
        for a in rows
    ]


@router.get("/projects/{project_id}/assessments/compare")
def compare_project_assessments(
    project_id: int,
    base_id: int = Query(..., description="Baseline assessment ID"),
    retest_id: int = Query(..., description="Retest assessment ID"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    verify_project_access(db, user, project_id)
    base = db.get(Assessment, base_id)
    retest = db.get(Assessment, retest_id)
    if not base or not retest or base.project_id != project_id or retest.project_id != project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Both assessments must exist and belong to this project.",
        )

    diff = compare_assessments(base.findings, retest.findings)
    return {
        "project_id": project_id,
        "base_assessment_id": base_id,
        "retest_assessment_id": retest_id,
        **diff,
    }


@router.get("/assessments/{assessment_id}/findings")
def list_assessment_findings(
    assessment_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    verify_project_access(db, user, assessment.project_id)

    return [
        {
            "id": f.id,
            "finding_ref": f.finding_ref,
            "fingerprint": f.fingerprint,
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
            "manual_notes": f.manual_notes,
            "poc_template": f.poc_template,
            "assigned_to": f.assigned_to,
        }
        for f in assessment.findings
    ]


@router.patch("/findings/{finding_id}")
def update_finding(
    finding_id: int,
    req: FindingUpdateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.get(FindingRecord, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    verify_project_access(db, user, finding.assessment.project_id, require_write=True)

    tracked_fields = ("severity", "validation_status", "remediation_status", "assigned_to")
    changes: dict[str, dict[str, str]] = {}

    for field_name in tracked_fields:
        new_val = getattr(req, field_name)
        if new_val is not None:
            old_val = getattr(finding, field_name) or ""
            if str(old_val) != str(new_val):
                setattr(finding, field_name, new_val)
                changes[field_name] = {"old": str(old_val), "new": str(new_val)}
                db.add(
                    FindingHistory(
                        finding_id=finding.id,
                        actor=user.username,
                        field_name=field_name,
                        old_value=str(old_val),
                        new_value=str(new_val),
                        comment=req.comment,
                    )
                )

    if req.manual_notes is not None:
        finding.manual_notes = req.manual_notes
    if req.poc_template is not None:
        finding.poc_template = req.poc_template

    db.commit()
    db.refresh(finding)

    record_audit_log(
        db,
        actor=user.username,
        action="finding.update",
        resource_type="finding",
        resource_id=finding.id,
        details={"changes": changes},
    )
    return {
        "id": finding.id,
        "validation_status": finding.validation_status,
        "remediation_status": finding.remediation_status,
        "severity": finding.severity,
        "manual_notes": finding.manual_notes,
        "changes_recorded": list(changes.keys()),
    }


@router.get("/findings/{finding_id}/history")
def get_finding_history(
    finding_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    finding = db.get(FindingRecord, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    verify_project_access(db, user, finding.assessment.project_id)

    return [
        {
            "id": h.id,
            "actor": h.actor,
            "field_name": h.field_name,
            "old_value": h.old_value,
            "new_value": h.new_value,
            "comment": h.comment,
            "changed_at": h.changed_at.isoformat(),
        }
        for h in finding.history
    ]