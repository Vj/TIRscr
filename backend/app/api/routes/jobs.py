from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, sessionmaker

from app.core.auth import get_current_user, verify_project_access
from app.db.session import get_db
from app.models.entities import Assessment, User
from app.models.job import ScanJob
from workers.tasks import execute_scan_job, run_assessment_task

router = APIRouter(prefix="/api/v1", tags=["Async Jobs & SBOM"])


class AsyncLocalScanRequest(BaseModel):
    directory_path: str
    offline_mode: bool = True
    report_mode: str = Field(default="technical", pattern="^(technical|executive)$")


@router.post("/projects/{project_id}/assessments/async", status_code=status.HTTP_202_ACCEPTED)
def queue_async_local_scan(
    project_id: int,
    req: AsyncLocalScanRequest,
    background_tasks: BackgroundTasks,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    verify_project_access(db, user, project_id, require_write=True)
    target = Path(req.directory_path)
    if not target.exists() or not target.is_dir():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target directory does not exist.")

    job_id = str(uuid.uuid4())
    job = ScanJob(
        id=job_id,
        project_id=project_id,
        created_by=user.username,
        status="queued",
        stage="queued",
        progress_pct=5,
    )
    db.add(job)
    db.commit()

    use_celery = os.getenv("USE_CELERY", "false").lower() == "true"
    if use_celery:
        run_assessment_task.delay(
            job_id=job_id,
            project_id=project_id,
            actor=user.username,
            target_path=str(target),
            source_type="local_dir",
            source_label=target.name,
            offline_mode=req.offline_mode,
            report_mode=req.report_mode,
        )
    else:
        # Local Windows / dev fallback using same DB bind as active session
        bind = db.get_bind()
        session_factory = sessionmaker(bind=bind, autoflush=False, autocommit=False, expire_on_commit=False)
        background_tasks.add_task(
            execute_scan_job,
            job_id=job_id,
            project_id=project_id,
            actor=user.username,
            target_path=str(target),
            source_type="local_dir",
            source_label=target.name,
            offline_mode=req.offline_mode,
            report_mode=req.report_mode,
            db_session_factory=session_factory,
        )

    return {"job_id": job_id, "project_id": project_id, "status": "queued", "executor": "celery" if use_celery else "background"}


@router.get("/jobs/{job_id}")
def get_job_status(
    job_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    job = db.get(ScanJob, job_id)
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found.")
    verify_project_access(db, user, job.project_id)

    return {
        "job_id": job.id,
        "project_id": job.project_id,
        "status": job.status,
        "stage": job.stage,
        "progress_pct": job.progress_pct,
        "assessment_id": job.assessment_id,
        "error_message": job.error_message,
    }


@router.get("/assessments/{assessment_id}/sbom")
def get_assessment_sbom(
    assessment_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    verify_project_access(db, user, assessment.project_id)

    sbom_path_str = (assessment.report_paths_json or {}).get("sbom")
    if not sbom_path_str or not Path(sbom_path_str).exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SBOM artifact not available for this assessment.")
    return json.loads(Path(sbom_path_str).read_text(encoding="utf-8"))