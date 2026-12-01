from __future__ import annotations

import hashlib
import os
import re
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.core.config import settings
from app.db.session import get_db
from app.models.entities import FindingRecord, User
from app.models.evidence import FindingEvidence

router = APIRouter(prefix="/api/v1", tags=["Finding Evidence Attachments"])

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".txt", ".log", ".json", ".md", ".http"}
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def _sanitize_filename(raw_name: str) -> str:
    base = Path(raw_name or "evidence.txt").name
    cleaned = SAFE_NAME_RE.sub("_", base)
    return cleaned[:180] or "evidence.txt"


@router.post("/findings/{finding_id}/evidence", status_code=status.HTTP_201_CREATED)
async def upload_finding_evidence(
    finding_id: int,
    file: UploadFile = File(...),
    caption: Optional[str] = Form(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.get(FindingRecord, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    project_id = finding.assessment.project_id
    verify_project_access(db, user, project_id, require_write=True)

    safe_name = _sanitize_filename(file.filename or "evidence.txt")
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Disallowed evidence file type '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    blob = await file.read()
    if len(blob) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Evidence file is empty.")
    if len(blob) > settings.max_evidence_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Evidence file exceeds size limit.")

    digest = hashlib.sha256(blob).hexdigest()
    target_dir = (settings.evidence_dir / f"proj_{project_id}" / f"finding_{finding_id}").resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    disk_path = target_dir / f"{uuid.uuid4().hex[:12]}_{safe_name}"
    disk_path.write_bytes(blob)

    rec = FindingEvidence(
        finding_id=finding_id,
        filename=safe_name,
        stored_path=str(disk_path),
        content_type=file.content_type or "application/octet-stream",
        size_bytes=len(blob),
        sha256=digest,
        caption=caption,
        uploaded_by=user.username,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    record_audit_log(
        db,
        actor=user.username,
        action="evidence.upload",
        resource_type="finding",
        resource_id=finding_id,
        details={"evidence_id": rec.id, "filename": safe_name, "sha256": digest},
    )
    return {
        "id": rec.id,
        "finding_id": rec.finding_id,
        "filename": rec.filename,
        "content_type": rec.content_type,
        "size_bytes": rec.size_bytes,
        "sha256": rec.sha256,
        "caption": rec.caption,
        "uploaded_by": rec.uploaded_by,
        "uploaded_at": rec.uploaded_at.isoformat(),
    }


@router.get("/findings/{finding_id}/evidence")
def list_finding_evidence(
    finding_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    finding = db.get(FindingRecord, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    verify_project_access(db, user, finding.assessment.project_id)

    rows = (
        db.query(FindingEvidence)
        .filter(FindingEvidence.finding_id == finding_id)
        .order_by(FindingEvidence.uploaded_at.desc())
        .all()
    )
    return [
        {
            "id": r.id,
            "finding_id": r.finding_id,
            "filename": r.filename,
            "content_type": r.content_type,
            "size_bytes": r.size_bytes,
            "sha256": r.sha256,
            "caption": r.caption,
            "uploaded_by": r.uploaded_by,
            "uploaded_at": r.uploaded_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/evidence/{evidence_id}/download")
def download_finding_evidence(
    evidence_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rec = db.get(FindingEvidence, evidence_id)
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")
    finding = db.get(FindingRecord, rec.finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent finding not found.")
    verify_project_access(db, user, finding.assessment.project_id)

    file_path = Path(rec.stored_path)
    if not file_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence file missing on storage.")
    return FileResponse(path=file_path, media_type=rec.content_type, filename=rec.filename)


@router.delete("/evidence/{evidence_id}")
def delete_finding_evidence(
    evidence_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    rec = db.get(FindingEvidence, evidence_id)
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence item not found.")
    finding = db.get(FindingRecord, rec.finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent finding not found.")
    verify_project_access(db, user, finding.assessment.project_id, require_write=True)

    file_path = Path(rec.stored_path)
    if file_path.exists() and file_path.is_file():
        try:
            size = file_path.stat().st_size
            if size > 0:
                with file_path.open("r+b") as fh:
                    fh.write(b"\x00" * min(size, 4 * 1024 * 1024))
                    fh.flush()
                    os.fsync(fh.fileno())
            file_path.unlink()
        except OSError:
            pass

    db.delete(rec)
    db.commit()
    record_audit_log(
        db,
        actor=user.username,
        action="evidence.delete",
        resource_type="evidence",
        resource_id=evidence_id,
        details={"finding_id": finding.id, "filename": rec.filename},
    )
    return {"deleted_id": evidence_id, "finding_id": finding.id}