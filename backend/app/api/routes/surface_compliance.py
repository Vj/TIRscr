from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, verify_project_access
from app.db.session import get_db
from app.models.entities import Assessment, User
from app.services.compliance import map_cwe_to_compliance, summarize_compliance

router = APIRouter(prefix="/api/v1", tags=["Attack Surface & Compliance"])


@router.get("/assessments/{assessment_id}/attack-surface")
def get_assessment_attack_surface(
    assessment_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    verify_project_access(db, user, assessment.project_id)

    path_str = (assessment.report_paths_json or {}).get("attack_surface")
    if not path_str or not Path(path_str).exists():
        return {"assessment_id": assessment_id, "total_endpoints": 0, "endpoints_without_visible_auth": 0, "endpoints": []}
    data = json.loads(Path(path_str).read_text(encoding="utf-8"))
    return {"assessment_id": assessment_id, **data}


@router.get("/assessments/{assessment_id}/compliance")
def get_assessment_compliance(
    assessment_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Compute live compliance summary from current findings (respects False Positive suppressions)."""
    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    verify_project_access(db, user, assessment.project_id)

    finding_dicts = [
        {
            "cwe": f.cwe,
            "validation_status": f.validation_status,
            "compliance": map_cwe_to_compliance(f.cwe),
        }
        for f in assessment.findings
    ]
    return {"assessment_id": assessment_id, **summarize_compliance(finding_dicts)}