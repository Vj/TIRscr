from __future__ import annotations

import time

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.auth import record_audit_log, require_roles, verify_project_access
from app.core.config import settings
from app.core.hardening import secure_delete_directory
from app.db.session import get_db
from app.models.entities import Project, User

router = APIRouter(prefix="/api/v1", tags=["Data Retention & Secure Deletion"])


@router.delete("/projects/{project_id}/workspaces")
def purge_project_workspaces(
    project_id: int,
    user: User = Depends(require_roles("admin", "lead_analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Immediately zero-wipe and delete extracted source workspaces for a project (SOW Section 7)."""
    verify_project_access(db, user, project_id, require_write=True)
    ws_root = settings.workspace_dir
    removed_dirs = 0
    wiped_files = 0

    if ws_root.exists():
        for entry in ws_root.glob(f"proj_{project_id}_*"):
            if entry.is_dir():
                wiped_files += secure_delete_directory(entry, ws_root)
                removed_dirs += 1

    record_audit_log(
        db,
        actor=user.username,
        action="workspace.secure_purge",
        resource_type="project",
        resource_id=project_id,
        details={"removed_dirs": removed_dirs, "wiped_files": wiped_files},
    )
    return {"project_id": project_id, "removed_dirs": removed_dirs, "wiped_files": wiped_files}


@router.post("/admin/retention/enforce")
def enforce_retention_policy(
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict:
    """Enforce per-project source retention windows across all workspaces."""
    ws_root = settings.workspace_dir
    now = time.time()
    purged_dirs = 0
    wiped_files = 0

    if ws_root.exists():
        projects = {p.id: p.retention_days for p in db.query(Project).all()}
        for entry in ws_root.iterdir():
            if not entry.is_dir() or not entry.name.startswith("proj_"):
                continue
            parts = entry.name.split("_")
            if len(parts) < 3 or not parts[1].isdigit():
                continue
            proj_id = int(parts[1])
            retention_days = projects.get(proj_id, settings.source_retention_days)
            age_days = (now - entry.stat().st_mtime) / 86400.0
            if age_days >= retention_days:
                wiped_files += secure_delete_directory(entry, ws_root)
                purged_dirs += 1

    record_audit_log(
        db,
        actor=admin.username,
        action="retention.enforce",
        resource_type="system",
        details={"purged_dirs": purged_dirs, "wiped_files": wiped_files},
    )
    return {"purged_dirs": purged_dirs, "wiped_files": wiped_files}