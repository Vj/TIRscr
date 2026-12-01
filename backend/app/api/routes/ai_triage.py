from __future__ import annotations

from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.core.config import settings
from app.db.session import get_db
from app.models.entities import FindingRecord, User
from app.services.local_llm_triage import LocalLlmPolicyError, run_local_ollama_triage

router = APIRouter(prefix="/api/v1", tags=["Local-Only AI Triage (Optional)"])


class TriageRequest(BaseModel):
    model: Optional[str] = None


@router.post("/findings/{finding_id}/triage/ai")
def triage_finding_local_llm(
    finding_id: int,
    req: TriageRequest | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """
    Optional localhost-only Ollama triage assistant.
    Disabled by default (ENABLE_LOCAL_LLM_TRIAGE=false) and audit-logged on every request.
    """
    if not settings.enable_local_llm_triage:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local LLM triage is disabled by default. Set ENABLE_LOCAL_LLM_TRIAGE=true to opt in.",
        )

    finding = db.get(FindingRecord, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    verify_project_access(db, user, finding.assessment.project_id, require_write=True)

    chosen_model = (req.model if req and req.model else None) or settings.ollama_model
    payload = {
        "vulnerability_name": finding.vulnerability_name,
        "severity": finding.severity,
        "cwe": finding.cwe,
        "affected_file": finding.affected_file,
        "line_start": finding.line_start,
        "code_snippet": finding.code_snippet,
        "description": finding.description,
        "recommendation": finding.recommendation,
    }

    try:
        suggestion = run_local_ollama_triage(
            finding_payload=payload,
            base_url=settings.ollama_base_url,
            model=chosen_model,
        )
    except LocalLlmPolicyError as exc:
        record_audit_log(
            db,
            actor=user.username,
            action="ai_triage.policy_blocked",
            resource_type="finding",
            resource_id=finding.id,
            status_label="blocked",
            details={"reason": str(exc)},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Local Ollama service unavailable at {settings.ollama_base_url}: {exc}",
        )

    record_audit_log(
        db,
        actor=user.username,
        action="ai_triage.local_ollama",
        resource_type="finding",
        resource_id=finding.id,
        details={"model": chosen_model, "suggested_validation": suggestion["suggested_validation"]},
    )
    return {"finding_id": finding.id, **suggestion}