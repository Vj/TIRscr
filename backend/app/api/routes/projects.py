from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.auth import (
    get_current_user,
    record_audit_log,
    require_roles,
    verify_project_access,
)
from app.db.session import get_db
from app.models.entities import Client, Project, ProjectMembership, User

router = APIRouter(prefix="/api/v1", tags=["Clients & Projects"])


class ClientCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    industry: Optional[str] = None
    contact_email: Optional[str] = None


class ProjectCreateRequest(BaseModel):
    client_id: int
    name: str = Field(min_length=2, max_length=150)
    description: Optional[str] = None
    repository_url: Optional[str] = None
    retention_days: int = Field(default=30, ge=1, le=365)


class MemberAssignRequest(BaseModel):
    user_id: int
    access_level: str = Field(default="analyst", pattern="^(lead_analyst|analyst|viewer)$")


@router.post("/clients", status_code=status.HTTP_201_CREATED)
def create_client(
    req: ClientCreateRequest,
    user: User = Depends(require_roles("admin", "lead_analyst")),
    db: Session = Depends(get_db),
) -> dict:
    if db.query(Client).filter(Client.name == req.name).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Client name already exists.")

    client = Client(name=req.name, industry=req.industry, contact_email=req.contact_email)
    db.add(client)
    db.commit()
    db.refresh(client)

    record_audit_log(db, actor=user.username, action="client.create", resource_type="client", resource_id=client.id)
    return {"id": client.id, "name": client.name, "industry": client.industry}


@router.get("/clients")
def list_clients(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    if user.role == "admin":
        clients = db.query(Client).order_by(Client.name).all()
    else:
        clients = (
            db.query(Client)
            .join(Project, Project.client_id == Client.id)
            .join(ProjectMembership, ProjectMembership.project_id == Project.id)
            .filter(ProjectMembership.user_id == user.id)
            .distinct()
            .all()
        )
    return [{"id": c.id, "name": c.name, "industry": c.industry} for c in clients]


@router.post("/projects", status_code=status.HTTP_201_CREATED)
def create_project(
    req: ProjectCreateRequest,
    user: User = Depends(require_roles("admin", "lead_analyst")),
    db: Session = Depends(get_db),
) -> dict:
    client = db.get(Client, req.client_id)
    if not client:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found.")

    project = Project(
        client_id=req.client_id,
        name=req.name,
        description=req.description,
        repository_url=req.repository_url,
        retention_days=req.retention_days,
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    # Auto-assign non-admin creators to their own project
    if user.role != "admin":
        db.add(ProjectMembership(user_id=user.id, project_id=project.id, access_level="lead_analyst"))
        db.commit()

    record_audit_log(
        db,
        actor=user.username,
        action="project.create",
        resource_type="project",
        resource_id=project.id,
        details={"client_id": req.client_id},
    )
    return {"id": project.id, "client_id": project.client_id, "name": project.name}


@router.get("/projects")
def list_projects(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    if user.role == "admin":
        projects = db.query(Project).order_by(Project.created_at.desc()).all()
    else:
        projects = (
            db.query(Project)
            .join(ProjectMembership, ProjectMembership.project_id == Project.id)
            .filter(ProjectMembership.user_id == user.id)
            .order_by(Project.created_at.desc())
            .all()
        )
    return [
        {
            "id": p.id,
            "client_id": p.client_id,
            "name": p.name,
            "description": p.description,
            "retention_days": p.retention_days,
        }
        for p in projects
    ]


@router.post("/projects/{project_id}/members", status_code=status.HTTP_201_CREATED)
def assign_project_member(
    project_id: int,
    req: MemberAssignRequest,
    user: User = Depends(require_roles("admin", "lead_analyst")),
    db: Session = Depends(get_db),
) -> dict:
    verify_project_access(db, user, project_id, require_write=True)
    target_user = db.get(User, req.user_id)
    if not target_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target user not found.")

    existing = (
        db.query(ProjectMembership)
        .filter(
            ProjectMembership.project_id == project_id,
            ProjectMembership.user_id == req.user_id,
        )
        .first()
    )
    if existing:
        existing.access_level = req.access_level
    else:
        db.add(ProjectMembership(user_id=req.user_id, project_id=project_id, access_level=req.access_level))
    db.commit()

    record_audit_log(
        db,
        actor=user.username,
        action="project.assign_member",
        resource_type="project",
        resource_id=project_id,
        details={"target_user_id": req.user_id, "access_level": req.access_level},
    )
    return {"project_id": project_id, "user_id": req.user_id, "access_level": req.access_level}
