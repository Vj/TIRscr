from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, require_roles
from app.db.session import get_db
from app.models.entities import Assessment, AuditLog, FindingRecord, Project, ProjectMembership, User

router = APIRouter(prefix="/api/v1", tags=["Dashboard & Audit Logs"])


@router.get("/dashboard/summary")
def dashboard_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if user.role == "admin":
        project_ids = [p.id for p in db.query(Project.id).all()]
    else:
        project_ids = [
            m.project_id
            for m in db.query(ProjectMembership.project_id)
            .filter(ProjectMembership.user_id == user.id)
            .all()
        ]

    if not project_ids:
        return {
            "projects_count": 0,
            "assessments_count": 0,
            "severity_distribution": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
        }

    assessments = db.query(Assessment.id).filter(Assessment.project_id.in_(project_ids)).all()
    assessment_ids = [a.id for a in assessments]

    findings = (
        db.query(FindingRecord.severity)
        .filter(
            FindingRecord.assessment_id.in_(assessment_ids),
            FindingRecord.validation_status != "False Positive",
        )
        .all()
        if assessment_ids
        else []
    )

    counts = Counter(f.severity for f in findings)
    return {
        "projects_count": len(project_ids),
        "assessments_count": len(assessment_ids),
        "severity_distribution": {
            "Critical": counts.get("Critical", 0),
            "High": counts.get("High", 0),
            "Medium": counts.get("Medium", 0),
            "Low": counts.get("Low", 0),
            "Informational": counts.get("Informational", 0),
        },
    }


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = 100,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> list[dict]:
    logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": l.id,
            "timestamp": l.timestamp.isoformat(),
            "actor": l.actor,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "status": l.status,
            "details": l.details_json,
        }
        for l in logs
    ]
