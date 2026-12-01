from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.api.routes.assessments import _persist_scan_result
from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.core.config import settings
from app.db.session import get_db
from app.models.entities import Assessment, FindingRecord, User
from app.schemas.finding import Confidence, Finding, Severity
from app.services.retest import compute_finding_fingerprint
from app.services.sarif_merge import correlate_and_deduplicate, parse_sarif_to_findings

router = APIRouter(prefix="/api/v1", tags=["External SARIF Ingestion"])


@router.post("/projects/{project_id}/assessments/import-sarif", status_code=status.HTTP_201_CREATED)
async def import_external_sarif(
    project_id: int,
    file: UploadFile = File(...),
    target_assessment_id: Optional[int] = Form(None),
    report_mode: str = Form("technical"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """
    Import an external SARIF 2.1.0 file into TIRscr.
    - If target_assessment_id is omitted, creates a new correlated assessment.
    - If target_assessment_id is provided, correlates & merges new findings into that assessment.
    """
    verify_project_access(db, user, project_id, require_write=True)
    raw = await file.read()
    try:
        sarif_doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is not valid UTF-8 JSON/SARIF.")

    if "runs" not in sarif_doc or not isinstance(sarif_doc["runs"], list):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid SARIF document: missing 'runs' array.")

    imported = parse_sarif_to_findings(sarif_doc)
    deduped_imported, stats = correlate_and_deduplicate(imported)

    if target_assessment_id is None:
        scan_payload = {
            "project": {
                "project_name": file.filename or "external-sarif",
                "root_path": "external-sarif",
                "total_files": len({f.affected_file for f in deduped_imported}),
                "total_loc": 0,
                "languages": {},
                "frameworks": [],
                "dependency_manifests": [],
                "config_files": [],
            },
            "offline_mode": settings.offline_mode,
            "db_metadata": settings.load_db_metadata(),
            "findings": [f.model_dump() for f in deduped_imported],
        }
        persisted = _persist_scan_result(
            db,
            project_id=project_id,
            actor=user.username,
            source_type="sarif_import",
            source_label=file.filename or "external.sarif",
            scan_result=scan_payload,
            report_mode=report_mode,
        )
        return {**persisted, "correlation": stats, "mode": "new_assessment"}

    # Merge into existing assessment with cross-tool correlation
    assessment = db.get(Assessment, target_assessment_id)
    if not assessment or assessment.project_id != project_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target assessment not found in this project.")

    existing_models = [
        Finding(
            finding_id=rec.finding_ref,
            vulnerability_name=rec.vulnerability_name,
            severity=Severity(rec.severity),
            cwe=rec.cwe,
            owasp_mapping=rec.owasp_mapping,
            affected_file=rec.affected_file,
            line_start=rec.line_start,
            line_end=rec.line_end,
            code_snippet=rec.code_snippet,
            description=rec.description,
            impact=rec.impact,
            attack_scenario=rec.attack_scenario,
            recommendation=rec.recommendation,
            confidence=Confidence(rec.confidence),
            source_engine=rec.source_engine,
            rule_id=rec.rule_id,
            is_secret=rec.is_secret,
        )
        for rec in assessment.findings
    ]
    existing_count = len(existing_models)
    merged_list, merge_stats = correlate_and_deduplicate(existing_models + deduped_imported)

    # Update existing records that gained corroborating engines & insert newly discovered ones
    for idx, rec in enumerate(assessment.findings):
        updated = merged_list[idx]
        rec.source_engine = updated.source_engine
        rec.severity = updated.severity.value
        rec.confidence = updated.confidence.value

    added_count = 0
    for new_f in merged_list[existing_count:]:
        fp = compute_finding_fingerprint(
            rule_id=new_f.rule_id,
            vulnerability_name=new_f.vulnerability_name,
            affected_file=new_f.affected_file,
            code_snippet=new_f.code_snippet,
        )
        db.add(
            FindingRecord(
                assessment_id=assessment.id,
                finding_ref=new_f.finding_id,
                fingerprint=fp,
                vulnerability_name=new_f.vulnerability_name,
                severity=new_f.severity.value,
                cwe=new_f.cwe,
                owasp_mapping=new_f.owasp_mapping,
                affected_file=new_f.affected_file,
                line_start=new_f.line_start,
                line_end=new_f.line_end,
                code_snippet=new_f.code_snippet,
                description=new_f.description,
                impact=new_f.impact,
                attack_scenario=new_f.attack_scenario,
                recommendation=new_f.recommendation,
                confidence=new_f.confidence.value,
                source_engine=new_f.source_engine,
                rule_id=new_f.rule_id,
                is_secret=new_f.is_secret,
            )
        )
        added_count += 1

    db.commit()
    record_audit_log(
        db,
        actor=user.username,
        action="assessment.sarif_merge",
        resource_type="assessment",
        resource_id=assessment.id,
        details={"filename": file.filename, "added": added_count, "merged": merge_stats["merged_count"]},
    )
    return {
        "assessment_id": assessment.id,
        "project_id": project_id,
        "mode": "merged",
        "added_findings": added_count,
        "correlation": merge_stats,
    }