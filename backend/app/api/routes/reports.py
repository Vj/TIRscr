from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.db.session import get_db
from app.models.entities import Assessment, User

router = APIRouter(prefix="/api/v1", tags=["Report Downloads"])

MEDIA_TYPES = {
    "html": "text/html",
    "pdf": "application/pdf",
    "json": "application/json",
    "csv": "text/csv",
    "sarif": "application/sarif+json",
    "sbom": "application/vnd.cyclonedx+json",
}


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