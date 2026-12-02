from __future__ import annotations

from pathlib import Path
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.core.config import settings
from app.db.session import get_db
from app.models.entities import User
from app.services.local_ai_code_review import extract_git_diff, run_local_ai_diff_review
from app.services.local_llm_triage import LocalLlmPolicyError

router = APIRouter(prefix="/api/v1", tags=["Local AI Semantic & Test Coverage Review"])


class DiffReviewRequest(BaseModel):
    diff_text: Optional[str] = None
    repository_path: Optional[str] = None
    base_ref: str = "HEAD~1"
    model: Optional[str] = None


@router.post("/projects/{project_id}/review/diff")
def review_project_diff_local_ai(
    project_id: int,
    req: DiffReviewRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """
    Opt-in localhost-only Ollama review of a unified diff + repository AST context.
    Identifies semantic/concurrency bugs, breaking changes, and missing unit/integration tests.
    """
    if not settings.enable_local_llm_triage:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local AI review is disabled by default. Set ENABLE_LOCAL_LLM_TRIAGE=true to opt in.",
        )

    verify_project_access(db, user, project_id, require_write=True)

    repo_dir: Path | None = None
    if req.repository_path:
        repo_dir = Path(req.repository_path)
        if not repo_dir.exists() or not repo_dir.is_dir():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Repository path does not exist.")

    diff_content = req.diff_text or ""
    if not diff_content.strip() and repo_dir is not None:
        try:
            diff_content = extract_git_diff(repo_dir, base_ref=req.base_ref)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if not diff_content.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either diff_text or a local repository_path with uncommitted/recent git changes.",
        )

    chosen_model = req.model or settings.ollama_model
    try:
        review = run_local_ai_diff_review(
            diff_text=diff_content,
            repo_dir=repo_dir,
            base_url=settings.ollama_base_url,
            model=chosen_model,
        )
    except LocalLlmPolicyError as exc:
        record_audit_log(
            db,
            actor=user.username,
            action="ai_code_review.policy_blocked",
            resource_type="project",
            resource_id=project_id,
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
        action="ai_code_review.diff",
        resource_type="project",
        resource_id=project_id,
        details={"model": chosen_model, **review["summary"]},
    )
    return {"project_id": project_id, **review}