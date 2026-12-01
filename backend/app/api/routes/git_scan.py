from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.routes.assessments import _persist_scan_result
from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.core.config import settings
from app.db.session import get_db
from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.models.entities import User
from app.services.git_ingest import GitIngestionError, clone_git_repository, validate_git_url

router = APIRouter(prefix="/api/v1", tags=["Authorized Git Repository Scanning"])
orchestrator = ScanOrchestrator()


class GitAssessmentRequest(BaseModel):
    repository_url: str
    branch: Optional[str] = None
    auth_token: Optional[str] = None
    scan_git_history: bool = True
    report_mode: str = Field(default="technical", pattern="^(technical|executive)$")


@router.post("/projects/{project_id}/assessments/git", status_code=status.HTTP_201_CREATED)
def run_project_git_assessment(
    project_id: int,
    req: GitAssessmentRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """
    Clone and scan an authorized remote GitHub/GitLab/Bitbucket repository.
    Blocked whenever OFFLINE_MODE=true or ALLOW_EXTERNAL_NETWORK=false (SOW Section 4 & 7).
    """
    verify_project_access(db, user, project_id, require_write=True)

    if settings.offline_mode or not settings.allow_external_network:
        record_audit_log(
            db,
            actor=user.username,
            action="assessment.git_blocked_offline",
            resource_type="project",
            resource_id=project_id,
            status_label="blocked",
            details={"reason": "offline_mode_enforced"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Remote Git cloning is disabled in Offline Mode. Set OFFLINE_MODE=false and ALLOW_EXTERNAL_NETWORK=true for authorized online scans.",
        )

    try:
        safe_url = validate_git_url(req.repository_url)
    except GitIngestionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    run_token = uuid.uuid4().hex[:12]
    work_dir = settings.workspace_dir / f"proj_{project_id}_{run_token}"
    clone_dir = work_dir / "src"

    try:
        clone_git_repository(
            repo_url=safe_url,
            dest_dir=clone_dir,
            branch=req.branch,
            auth_token=req.auth_token,
            full_history=req.scan_git_history,
        )
    except GitIngestionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    scan_result = orchestrator.run_scan(
        clone_dir,
        ScanOptions(offline_mode=False, scan_git_history=req.scan_git_history),
    )
    label = f"{safe_url.rstrip('/').split('/')[-1]} ({req.branch or 'default'})"
    return _persist_scan_result(
        db,
        project_id=project_id,
        actor=user.username,
        source_type="git",
        source_label=label,
        scan_result=scan_result,
        report_mode=req.report_mode,
    )