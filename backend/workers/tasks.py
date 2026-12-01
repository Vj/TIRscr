from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy.orm import Session

from app.api.routes.assessments import _persist_scan_result
from app.db.session import SessionLocal
from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.models.job import ScanJob
from workers.celery_app import celery_app


def execute_scan_job(
    *,
    job_id: str,
    project_id: int,
    actor: str,
    target_path: str,
    source_type: str,
    source_label: str,
    offline_mode: bool,
    report_mode: str,
    db_session_factory=SessionLocal,
) -> dict:
    db: Session = db_session_factory()
    try:
        job = db.get(ScanJob, job_id)
        if not job:
            return {"status": "missing"}

        job.status = "running"
        job.stage = "scanning_source"
        job.progress_pct = 25
        job.updated_at = datetime.now(timezone.utc)
        db.commit()

        orch = ScanOrchestrator()
        scan_result = orch.run_scan(Path(target_path), ScanOptions(offline_mode=offline_mode))

        job.stage = "persisting_findings_and_reports"
        job.progress_pct = 80
        job.updated_at = datetime.now(timezone.utc)
        db.commit()

        persisted = _persist_scan_result(
            db,
            project_id=project_id,
            actor=actor,
            source_type=source_type,
            source_label=source_label,
            scan_result=scan_result,
            report_mode=report_mode,
        )

        job.status = "completed"
        job.stage = "done"
        job.progress_pct = 100
        job.assessment_id = persisted["assessment_id"]
        job.updated_at = datetime.now(timezone.utc)
        db.commit()
        return {"job_id": job_id, "assessment_id": persisted["assessment_id"], "status": "completed"}
    except Exception as exc:
        job = db.get(ScanJob, job_id)
        if job:
            job.status = "failed"
            job.stage = "error"
            job.error_message = str(exc)
            job.updated_at = datetime.now(timezone.utc)
            db.commit()
        return {"job_id": job_id, "status": "failed", "error": str(exc)}
    finally:
        db.close()


@celery_app.task(name="tirscr.run_assessment")
def run_assessment_task(
    job_id: str,
    project_id: int,
    actor: str,
    target_path: str,
    source_type: str,
    source_label: str,
    offline_mode: bool = True,
    report_mode: str = "technical",
) -> dict:
    return execute_scan_job(
        job_id=job_id,
        project_id=project_id,
        actor=actor,
        target_path=target_path,
        source_type=source_type,
        source_label=source_label,
        offline_mode=offline_mode,
        report_mode=report_mode,
    )