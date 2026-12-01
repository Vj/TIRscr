#!/usr/bin/env bash
set -euo pipefail

# Allow running either from workspace root or directly inside ./tirscr
if [[ -d "tirscr/backend" ]]; then
  cd tirscr
elif [[ ! -d "backend/app" ]]; then
  echo "ERROR: Run this script from the parent directory containing tirscr/ or inside tirscr/."
  exit 1
fi

echo "==> Step 2: Building Database Layer, JWT/RBAC Auth, Project Segregation, Retesting Diff & Persistent APIs"

# ------------------------------------------------------------------------------
# 1. Database Engine & Session Management (SQLite local / PostgreSQL prod)
# ------------------------------------------------------------------------------
cat << 'EOF' > backend/app/db/session.py
from __future__ import annotations

import os
from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


def _build_engine(database_url: str | None = None):
    url = database_url or os.getenv("DATABASE_URL", "sqlite:///./tirscr_local.db")
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args, future=True)


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    # Ensure all ORM models are registered before creating tables
    from app.models import entities  # noqa: F401

    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
EOF

# ------------------------------------------------------------------------------
# 2. Relational Data Model (SOW Sections 3.1, 3.7, 4, 5, 7)
# ------------------------------------------------------------------------------
cat << 'EOF' > backend/app/models/entities.py
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # Roles: admin | lead_analyst | analyst | viewer
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    memberships: Mapped[List["ProjectMembership"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False, index=True)
    industry: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    contact_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    projects: Mapped[List["Project"]] = relationship(
        back_populates="client", cascade="all, delete-orphan"
    )


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(150), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    repository_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    retention_days: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    client: Mapped["Client"] = relationship(back_populates="projects")
    memberships: Mapped[List["ProjectMembership"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    assessments: Mapped[List["Assessment"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )


class ProjectMembership(Base):
    __tablename__ = "project_memberships"
    __table_args__ = (UniqueConstraint("user_id", "project_id", name="uq_user_project"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    access_level: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    user: Mapped["User"] = relationship(back_populates="memberships")
    project: Mapped["Project"] = relationship(back_populates="memberships")


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)  # zip_upload | local_dir | git
    source_label: Mapped[str] = mapped_column(String(255), nullable=False)
    offline_mode: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    total_files: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_loc: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    languages_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    frameworks_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    db_metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    report_paths_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped["Project"] = relationship(back_populates="assessments")
    findings: Mapped[List["FindingRecord"]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )


class FindingRecord(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False)
    finding_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    vulnerability_name: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    cwe: Mapped[str] = mapped_column(String(128), nullable=False)
    owasp_mapping: Mapped[str] = mapped_column(String(255), nullable=False)
    affected_file: Mapped[str] = mapped_column(String(500), nullable=False)
    line_start: Mapped[int] = mapped_column(Integer, nullable=False)
    line_end: Mapped[int] = mapped_column(Integer, nullable=False)
    code_snippet: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False)
    attack_scenario: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(String(32), default="Medium", nullable=False)
    validation_status: Mapped[str] = mapped_column(String(32), default="Potential", nullable=False)
    remediation_status: Mapped[str] = mapped_column(String(32), default="Open", nullable=False)
    source_engine: Mapped[str] = mapped_column(String(64), default="TIRscr", nullable=False)
    rule_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_secret: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    manual_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    poc_template: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    assigned_to: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    assessment: Mapped["Assessment"] = relationship(back_populates="findings")
    history: Mapped[List["FindingHistory"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class FindingHistory(Base):
    __tablename__ = "finding_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    field_name: Mapped[str] = mapped_column(String(64), nullable=False)
    old_value: Mapped[str] = mapped_column(Text, nullable=False)
    new_value: Mapped[str] = mapped_column(Text, nullable=False)
    comment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    finding: Mapped["FindingRecord"] = relationship(back_populates="history")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="success", nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
EOF

# ------------------------------------------------------------------------------
# 3. Authentication, Password Hashing, RBAC & Audit Helpers (SOW Section 7)
# ------------------------------------------------------------------------------
cat << 'EOF' > backend/app/core/auth.py
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import get_db
from app.models.entities import AuditLog, Project, ProjectMembership, User

PBKDF2_ITERATIONS = 600_000
JWT_ALGORITHM = "HS256"
TOKEN_TTL_MINUTES = 60

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(plain_password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        algo, iter_str, salt, expected_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            plain_password.encode("utf-8"),
            salt.encode("utf-8"),
            int(iter_str),
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def create_access_token(user: User, expires_minutes: int = TOKEN_TTL_MINUTES) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=JWT_ALGORITHM)


def record_audit_log(
    db: Session,
    *,
    actor: str,
    action: str,
    resource_type: str,
    resource_id: str | int | None = None,
    status_label: str = "success",
    details: dict[str, Any] | None = None,
) -> None:
    entry = AuditLog(
        actor=actor,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        status=status_label,
        details_json=details or {},
    )
    db.add(entry)
    db.commit()


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required.",
        )
    try:
        payload = jwt.decode(creds.credentials, settings.secret_key, algorithms=[JWT_ALGORITHM])
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        )

    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account disabled or not found.",
        )
    return user


def require_roles(*allowed_roles: str) -> Callable:
    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' is not authorized for this action.",
            )
        return current_user

    return _checker


def verify_project_access(
    db: Session,
    user: User,
    project_id: int,
    *,
    require_write: bool = False,
) -> Project:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    if user.role == "admin":
        return project

    membership = (
        db.query(ProjectMembership)
        .filter(
            ProjectMembership.project_id == project_id,
            ProjectMembership.user_id == user.id,
        )
        .first()
    )
    if not membership:
        record_audit_log(
            db,
            actor=user.username,
            action="project.access_denied",
            resource_type="project",
            resource_id=project_id,
            status_label="denied",
            details={"reason": "no_project_membership"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: you are not assigned to this project.",
        )

    if require_write and (user.role == "viewer" or membership.access_level == "viewer"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Read-only viewer role cannot modify project assessments or findings.",
        )

    return project
EOF

# ------------------------------------------------------------------------------
# 4. Retesting & Finding Diff Engine (SOW Section 3.7 & AT-15)
# ------------------------------------------------------------------------------
cat << 'EOF' > backend/app/services/retest.py
from __future__ import annotations

import hashlib
from typing import Iterable, List

from app.models.entities import FindingRecord


def compute_finding_fingerprint(
    *,
    rule_id: str | None,
    vulnerability_name: str,
    affected_file: str,
    code_snippet: str,
) -> str:
    """Stable hash linking the same vulnerability across baseline and retest assessments."""
    normalized_snippet = " ".join(code_snippet.strip().split())
    material = f"{rule_id or ''}|{vulnerability_name.strip().lower()}|{affected_file.replace('\\', '/')}|{normalized_snippet}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _serialize_brief(f: FindingRecord) -> dict:
    return {
        "id": f.id,
        "finding_ref": f.finding_ref,
        "fingerprint": f.fingerprint,
        "vulnerability_name": f.vulnerability_name,
        "severity": f.severity,
        "affected_file": f.affected_file,
        "line_start": f.line_start,
        "validation_status": f.validation_status,
        "remediation_status": f.remediation_status,
    }


def compare_assessments(
    base_findings: Iterable[FindingRecord],
    retest_findings: Iterable[FindingRecord],
) -> dict:
    base_map = {f.fingerprint: f for f in base_findings}
    retest_map = {f.fingerprint: f for f in retest_findings}

    fixed: List[dict] = []
    outstanding: List[dict] = []
    newly_introduced: List[dict] = []

    for fp, bf in base_map.items():
        if fp in retest_map:
            outstanding.append(_serialize_brief(retest_map[fp]))
        else:
            fixed.append(_serialize_brief(bf))

    for fp, rf in retest_map.items():
        if fp not in base_map:
            newly_introduced.append(_serialize_brief(rf))

    return {
        "summary": {
            "fixed_count": len(fixed),
            "outstanding_count": len(outstanding),
            "new_count": len(newly_introduced),
        },
        "fixed": fixed,
        "outstanding": outstanding,
        "new": newly_introduced,
    }
EOF

# ------------------------------------------------------------------------------
# 5. API Routers: Auth, Clients/Projects, Assessments/Findings, Dashboard
# ------------------------------------------------------------------------------
cat << 'EOF' > backend/app/api/routes/auth.py
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.auth import (
    create_access_token,
    get_current_user,
    hash_password,
    record_audit_log,
    require_roles,
    verify_password,
)
from app.db.session import get_db
from app.models.entities import User

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication & Users"])


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str
    full_name: str
    password: str = Field(min_length=10)
    role: str = Field(default="analyst", pattern="^(admin|lead_analyst|analyst|viewer)$")


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/bootstrap", status_code=status.HTTP_201_CREATED)
def bootstrap_admin(req: UserCreateRequest, db: Session = Depends(get_db)) -> dict:
    """One-time creation of the initial administrator account on a fresh installation."""
    if db.query(User).count() > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="System already bootstrapped. Ask an admin to create additional users.",
        )

    admin = User(
        username=req.username,
        email=req.email,
        full_name=req.full_name,
        password_hash=hash_password(req.password),
        role="admin",
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)

    record_audit_log(
        db,
        actor=admin.username,
        action="auth.bootstrap_admin",
        resource_type="user",
        resource_id=admin.id,
    )
    return {"id": admin.id, "username": admin.username, "role": admin.role}


@router.post("/login")
def login(req: LoginRequest, db: Session = Depends(get_db)) -> dict:
    user = db.query(User).filter(User.username == req.username).first()
    if not user or not user.is_active or not verify_password(req.password, user.password_hash):
        record_audit_log(
            db,
            actor=req.username,
            action="auth.login",
            resource_type="user",
            status_label="failed",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    token = create_access_token(user)
    record_audit_log(
        db,
        actor=user.username,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user.id, "username": user.username, "role": user.role, "full_name": user.full_name},
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    req: UserCreateRequest,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict:
    if db.query(User).filter((User.username == req.username) | (User.email == req.email)).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username or email already exists.")

    user = User(
        username=req.username,
        email=req.email,
        full_name=req.full_name,
        password_hash=hash_password(req.password),
        role=req.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_log(
        db,
        actor=admin.username,
        action="user.create",
        resource_type="user",
        resource_id=user.id,
        details={"role": user.role},
    )
    return {"id": user.id, "username": user.username, "role": user.role}


@router.get("/me")
def get_me(current_user: User = Depends(get_current_user)) -> dict:
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "full_name": current_user.full_name,
        "role": current_user.role,
    }
EOF

cat << 'EOF' > backend/app/api/routes/projects.py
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
EOF

cat << 'EOF' > backend/app/api/routes/assessments.py
from __future__ import annotations

import shutil
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, record_audit_log, verify_project_access
from app.core.config import settings
from app.core.security import ArchiveSecurityError, safe_extract_zip
from app.db.session import get_db
from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.engines.reporter import export_reports
from app.models.entities import Assessment, FindingHistory, FindingRecord, User
from app.services.retest import compare_assessments, compute_finding_fingerprint

router = APIRouter(prefix="/api/v1", tags=["Assessments, Findings & Retesting"])
orchestrator = ScanOrchestrator()


class LocalAssessmentRequest(BaseModel):
    directory_path: str
    offline_mode: bool = True
    report_mode: str = Field(default="technical", pattern="^(technical|executive)$")


class FindingUpdateRequest(BaseModel):
    severity: Optional[str] = Field(default=None, pattern="^(Critical|High|Medium|Low|Informational)$")
    validation_status: Optional[str] = Field(default=None, pattern="^(Potential|Confirmed|False Positive)$")
    remediation_status: Optional[str] = Field(default=None, pattern="^(Open|Fixed|Accepted Risk|Retested)$")
    assigned_to: Optional[str] = None
    manual_notes: Optional[str] = None
    poc_template: Optional[str] = None
    comment: Optional[str] = None


def _persist_scan_result(
    db: Session,
    *,
    project_id: int,
    actor: str,
    source_type: str,
    source_label: str,
    scan_result: dict,
    report_mode: str,
) -> dict:
    proj_meta = scan_result["project"]
    assessment = Assessment(
        project_id=project_id,
        created_by=actor,
        source_type=source_type,
        source_label=source_label,
        offline_mode=scan_result["offline_mode"],
        status="completed",
        total_files=proj_meta["total_files"],
        total_loc=proj_meta["total_loc"],
        languages_json=proj_meta["languages"],
        frameworks_json=proj_meta["frameworks"],
        db_metadata_json=scan_result["db_metadata"],
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)

    for f in scan_result.get("findings", []):
        fp = compute_finding_fingerprint(
            rule_id=f.get("rule_id"),
            vulnerability_name=f["vulnerability_name"],
            affected_file=f["affected_file"],
            code_snippet=f["code_snippet"],
        )
        db.add(
            FindingRecord(
                assessment_id=assessment.id,
                finding_ref=f["finding_id"],
                fingerprint=fp,
                vulnerability_name=f["vulnerability_name"],
                severity=f["severity"],
                cwe=f["cwe"],
                owasp_mapping=f["owasp_mapping"],
                affected_file=f["affected_file"],
                line_start=f["line_start"],
                line_end=f["line_end"],
                code_snippet=f["code_snippet"],
                description=f["description"],
                impact=f["impact"],
                attack_scenario=f["attack_scenario"],
                recommendation=f["recommendation"],
                confidence=f.get("confidence", "Medium"),
                validation_status=f.get("validation_status", "Potential"),
                remediation_status=f.get("remediation_status", "Open"),
                source_engine=f.get("source_engine", "TIRscr"),
                rule_id=f.get("rule_id"),
                is_secret=f.get("is_secret", False),
            )
        )

    out_dir = settings.report_dir / f"project_{project_id}" / f"assessment_{assessment.id}"
    report_paths = export_reports(scan_result, out_dir, report_mode=report_mode)
    assessment.report_paths_json = report_paths
    db.commit()

    record_audit_log(
        db,
        actor=actor,
        action="assessment.run",
        resource_type="assessment",
        resource_id=assessment.id,
        details={
            "project_id": project_id,
            "source_type": source_type,
            "offline_mode": assessment.offline_mode,
            "findings_count": len(scan_result.get("findings", [])),
        },
    )

    return {
        "assessment_id": assessment.id,
        "project_id": project_id,
        "offline_mode": assessment.offline_mode,
        "db_metadata": assessment.db_metadata_json,
        "total_files": assessment.total_files,
        "total_loc": assessment.total_loc,
        "languages": assessment.languages_json,
        "frameworks": assessment.frameworks_json,
        "findings_count": len(scan_result.get("findings", [])),
        "reports": report_paths,
    }


@router.post("/projects/{project_id}/assessments/local", status_code=status.HTTP_201_CREATED)
def run_project_local_assessment(
    project_id: int,
    req: LocalAssessmentRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    verify_project_access(db, user, project_id, require_write=True)
    target = Path(req.directory_path)
    if not target.exists() or not target.is_dir():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target directory does not exist.")

    scan_result = orchestrator.run_scan(target, ScanOptions(offline_mode=req.offline_mode))
    return _persist_scan_result(
        db,
        project_id=project_id,
        actor=user.username,
        source_type="local_dir",
        source_label=target.name,
        scan_result=scan_result,
        report_mode=req.report_mode,
    )


@router.post("/projects/{project_id}/assessments/upload-zip", status_code=status.HTTP_201_CREATED)
async def run_project_zip_assessment(
    project_id: int,
    file: UploadFile = File(...),
    offline_mode: bool = Form(True),
    report_mode: str = Form("technical"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    verify_project_access(db, user, project_id, require_write=True)
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .zip archives are accepted.")

    raw_bytes = await file.read()
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Archive exceeds size limit.")

    run_token = uuid.uuid4().hex[:12]
    work_dir = settings.workspace_dir / f"proj_{project_id}_{run_token}"
    extract_dir = work_dir / "src"
    zip_path = work_dir / "upload.zip"
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        zip_path.write_bytes(raw_bytes)
        safe_extract_zip(zip_path, extract_dir)
        zip_path.unlink(missing_ok=True)
    except ArchiveSecurityError as exc:
        shutil.rmtree(work_dir, ignore_errors=True)
        record_audit_log(
            db,
            actor=user.username,
            action="assessment.malicious_archive_blocked",
            resource_type="project",
            resource_id=project_id,
            status_label="blocked",
            details={"filename": file.filename, "reason": str(exc)},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    scan_result = orchestrator.run_scan(extract_dir, ScanOptions(offline_mode=offline_mode))
    return _persist_scan_result(
        db,
        project_id=project_id,
        actor=user.username,
        source_type="zip_upload",
        source_label=file.filename,
        scan_result=scan_result,
        report_mode=report_mode,
    )


@router.get("/projects/{project_id}/assessments")
def list_project_assessments(
    project_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    verify_project_access(db, user, project_id)
    rows = (
        db.query(Assessment)
        .filter(Assessment.project_id == project_id)
        .order_by(Assessment.created_at.desc())
        .all()
    )
    return [
        {
            "id": a.id,
            "source_type": a.source_type,
            "source_label": a.source_label,
            "offline_mode": a.offline_mode,
            "status": a.status,
            "total_files": a.total_files,
            "total_loc": a.total_loc,
            "languages": a.languages_json,
            "frameworks": a.frameworks_json,
            "created_by": a.created_by,
            "created_at": a.created_at.isoformat(),
            "findings_count": len(a.findings),
        }
        for a in rows
    ]


@router.get("/projects/{project_id}/assessments/compare")
def compare_project_assessments(
    project_id: int,
    base_id: int = Query(..., description="Baseline assessment ID"),
    retest_id: int = Query(..., description="Retest assessment ID"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    verify_project_access(db, user, project_id)
    base = db.get(Assessment, base_id)
    retest = db.get(Assessment, retest_id)
    if not base or not retest or base.project_id != project_id or retest.project_id != project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Both assessments must exist and belong to this project.",
        )

    diff = compare_assessments(base.findings, retest.findings)
    return {
        "project_id": project_id,
        "base_assessment_id": base_id,
        "retest_assessment_id": retest_id,
        **diff,
    }


@router.get("/assessments/{assessment_id}/findings")
def list_assessment_findings(
    assessment_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    assessment = db.get(Assessment, assessment_id)
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    verify_project_access(db, user, assessment.project_id)

    return [
        {
            "id": f.id,
            "finding_ref": f.finding_ref,
            "fingerprint": f.fingerprint,
            "vulnerability_name": f.vulnerability_name,
            "severity": f.severity,
            "cwe": f.cwe,
            "owasp_mapping": f.owasp_mapping,
            "affected_file": f.affected_file,
            "line_start": f.line_start,
            "line_end": f.line_end,
            "code_snippet": f.code_snippet,
            "description": f.description,
            "impact": f.impact,
            "attack_scenario": f.attack_scenario,
            "recommendation": f.recommendation,
            "confidence": f.confidence,
            "validation_status": f.validation_status,
            "remediation_status": f.remediation_status,
            "source_engine": f.source_engine,
            "manual_notes": f.manual_notes,
            "poc_template": f.poc_template,
            "assigned_to": f.assigned_to,
        }
        for f in assessment.findings
    ]


@router.patch("/findings/{finding_id}")
def update_finding(
    finding_id: int,
    req: FindingUpdateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.get(FindingRecord, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    verify_project_access(db, user, finding.assessment.project_id, require_write=True)

    tracked_fields = ("severity", "validation_status", "remediation_status", "assigned_to")
    changes: dict[str, dict[str, str]] = {}

    for field_name in tracked_fields:
        new_val = getattr(req, field_name)
        if new_val is not None:
            old_val = getattr(finding, field_name) or ""
            if str(old_val) != str(new_val):
                setattr(finding, field_name, new_val)
                changes[field_name] = {"old": str(old_val), "new": str(new_val)}
                db.add(
                    FindingHistory(
                        finding_id=finding.id,
                        actor=user.username,
                        field_name=field_name,
                        old_value=str(old_val),
                        new_value=str(new_val),
                        comment=req.comment,
                    )
                )

    if req.manual_notes is not None:
        finding.manual_notes = req.manual_notes
    if req.poc_template is not None:
        finding.poc_template = req.poc_template

    db.commit()
    db.refresh(finding)

    record_audit_log(
        db,
        actor=user.username,
        action="finding.update",
        resource_type="finding",
        resource_id=finding.id,
        details={"changes": changes},
    )
    return {
        "id": finding.id,
        "validation_status": finding.validation_status,
        "remediation_status": finding.remediation_status,
        "severity": finding.severity,
        "manual_notes": finding.manual_notes,
        "changes_recorded": list(changes.keys()),
    }


@router.get("/findings/{finding_id}/history")
def get_finding_history(
    finding_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    finding = db.get(FindingRecord, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    verify_project_access(db, user, finding.assessment.project_id)

    return [
        {
            "id": h.id,
            "actor": h.actor,
            "field_name": h.field_name,
            "old_value": h.old_value,
            "new_value": h.new_value,
            "comment": h.comment,
            "changed_at": h.changed_at.isoformat(),
        }
        for h in finding.history
    ]
EOF

cat << 'EOF' > backend/app/api/routes/dashboard.py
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
EOF

# ------------------------------------------------------------------------------
# 6. Wire Main FastAPI App with Lifespan DB Init & CORS
# ------------------------------------------------------------------------------
cat << 'EOF' > backend/app/main.py
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import assessments, auth, dashboard, projects
from app.core.config import settings
from app.db.session import init_db
from app.engines.orchestrator import ScanOrchestrator

orchestrator = ScanOrchestrator()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title=settings.app_name, version="0.2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(projects.router)
app.include_router(assessments.router)
app.include_router(dashboard.router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "org": settings.org_name, "tool": "TIRscr", "version": "0.2.0"}


@app.get("/api/v1/system/status")
def system_status() -> dict:
    return {
        "offline_mode": settings.offline_mode,
        "allow_external_network": settings.allow_external_network,
        "db_metadata": settings.load_db_metadata(),
        "engines_available": orchestrator.check_installed_engines(),
    }
EOF

# ------------------------------------------------------------------------------
# 7. End-to-End Acceptance Tests (AT-01, AT-10, AT-14, AT-15, AT-16, AT-18)
# ------------------------------------------------------------------------------
cat << 'EOF' > tests/test_step2_db_rbac_retest.py
from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes import assessments as assessments_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.main import app


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_tirscr.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    test_settings = Settings(
        workspace_dir=tmp_path / "workspaces",
        report_dir=tmp_path / "reports",
    )
    monkeypatch.setattr(assessments_route, "settings", test_settings)
    app.dependency_overrides[get_db] = _override_get_db

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
    engine.dispose()


def _make_zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _bootstrap_and_login(client: TestClient) -> tuple[dict, dict, int]:
    # 1. Bootstrap initial admin
    resp = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "username": "admin",
            "email": "admin@staarken.local",
            "full_name": "Staarken Admin",
            "password": "AdminStrongPassword!2026",
            "role": "admin",
        },
    )
    assert resp.status_code == 201

    login_admin = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "AdminStrongPassword!2026"},
    )
    assert login_admin.status_code == 200
    admin_hdr = {"Authorization": f"Bearer {login_admin.json()['access_token']}"}

    # 2. Create analyst user
    u_resp = client.post(
        "/api/v1/auth/users",
        headers=admin_hdr,
        json={
            "username": "analyst1",
            "email": "analyst1@staarken.local",
            "full_name": "Security Analyst",
            "password": "AnalystStrongPassword!2026",
            "role": "analyst",
        },
    )
    assert u_resp.status_code == 201
    analyst_id = u_resp.json()["id"]

    login_analyst = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst1", "password": "AnalystStrongPassword!2026"},
    )
    analyst_hdr = {"Authorization": f"Bearer {login_analyst.json()['access_token']}"}
    return admin_hdr, analyst_hdr, analyst_id


def test_at18_strict_project_rbac_segregation(api_client: TestClient) -> None:
    admin_hdr, analyst_hdr, analyst_id = _bootstrap_and_login(api_client)

    c_id = api_client.post("/api/v1/clients", headers=admin_hdr, json={"name": "Acme FinTech"}).json()["id"]
    p1 = api_client.post("/api/v1/projects", headers=admin_hdr, json={"client_id": c_id, "name": "Portal A"}).json()["id"]
    p2 = api_client.post("/api/v1/projects", headers=admin_hdr, json={"client_id": c_id, "name": "Portal B"}).json()["id"]

    # Assign analyst1 ONLY to Portal A
    assign = api_client.post(
        f"/api/v1/projects/{p1}/members",
        headers=admin_hdr,
        json={"user_id": analyst_id, "access_level": "analyst"},
    )
    assert assign.status_code == 201

    # Analyst sees only Portal A
    visible = api_client.get("/api/v1/projects", headers=analyst_hdr).json()
    assert [p["id"] for p in visible] == [p1]

    # Direct access to unassigned Portal B is strictly denied (403) and audit-logged
    denied = api_client.get(f"/api/v1/projects/{p2}/assessments", headers=analyst_hdr)
    assert denied.status_code == 403

    logs = api_client.get("/api/v1/audit-logs", headers=admin_hdr).json()
    assert any(l["action"] == "project.access_denied" and l["actor"] == "analyst1" for l in logs)


def test_at01_at10_at14_at15_zip_validation_history_and_retest(api_client: TestClient) -> None:
    admin_hdr, analyst_hdr, analyst_id = _bootstrap_and_login(api_client)

    c_id = api_client.post("/api/v1/clients", headers=admin_hdr, json={"name": "Beta Corp"}).json()["id"]
    p_id = api_client.post("/api/v1/projects", headers=admin_hdr, json={"client_id": c_id, "name": "Core API"}).json()["id"]
    api_client.post(
        f"/api/v1/projects/{p_id}/members",
        headers=admin_hdr,
        json={"user_id": analyst_id, "access_level": "analyst"},
    )

    # AT-01: Baseline ZIP upload with 2 hardcoded secrets
    v1_zip = _make_zip_bytes(
        {
            "app/config.py": 'API_KEY = "sk_live_BASELINE_SECRET_11111"\nDB_PASS = "SuperSecretPass99!"\n',
            "requirements.txt": "fastapi==0.115.0\n",
        }
    )
    r1 = api_client.post(
        f"/api/v1/projects/{p_id}/assessments/upload-zip",
        headers=analyst_hdr,
        files={"file": ("core_v1.zip", v1_zip, "application/zip")},
        data={"offline_mode": "true", "report_mode": "technical"},
    )
    assert r1.status_code == 201
    a1_id = r1.json()["assessment_id"]
    assert r1.json()["findings_count"] >= 1

    # AT-10: Analyst confirms finding & records validation history
    findings = api_client.get(f"/api/v1/assessments/{a1_id}/findings", headers=analyst_hdr).json()
    f_id = findings[0]["id"]
    patch_resp = api_client.patch(
        f"/api/v1/findings/{f_id}",
        headers=analyst_hdr,
        json={
            "validation_status": "Confirmed",
            "remediation_status": "Open",
            "manual_notes": "Verified active credential in config.py",
            "comment": "Confirmed during manual code review",
        },
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["validation_status"] == "Confirmed"

    history = api_client.get(f"/api/v1/findings/{f_id}/history", headers=analyst_hdr).json()
    assert len(history) == 1
    assert history[0]["field_name"] == "validation_status"
    assert history[0]["old_value"] == "Potential"
    assert history[0]["new_value"] == "Confirmed"

    # AT-15: Retest ZIP upload where secret was remediated
    v2_zip = _make_zip_bytes(
        {
            "app/config.py": "import os\nAPI_KEY = os.getenv('API_KEY')\n",
            "requirements.txt": "fastapi==0.115.0\n",
        }
    )
    r2 = api_client.post(
        f"/api/v1/projects/{p_id}/assessments/upload-zip",
        headers=analyst_hdr,
        files={"file": ("core_v2.zip", v2_zip, "application/zip")},
        data={"offline_mode": "true"},
    )
    assert r2.status_code == 201
    a2_id = r2.json()["assessment_id"]

    # AT-14: Assessment history returns both runs
    hist_list = api_client.get(f"/api/v1/projects/{p_id}/assessments", headers=analyst_hdr).json()
    assert len(hist_list) == 2

    # AT-15: Retest diff marks baseline finding as Fixed
    diff = api_client.get(
        f"/api/v1/projects/{p_id}/assessments/compare?base_id={a1_id}&retest_id={a2_id}",
        headers=analyst_hdr,
    ).json()
    assert diff["summary"]["fixed_count"] >= 1
    assert diff["summary"]["outstanding_count"] == 0


def test_at16_malicious_zip_blocked_and_audited(api_client: TestClient) -> None:
    admin_hdr, _, _ = _bootstrap_and_login(api_client)
    c_id = api_client.post("/api/v1/clients", headers=admin_hdr, json={"name": "SecTest"}).json()["id"]
    p_id = api_client.post("/api/v1/projects", headers=admin_hdr, json={"client_id": c_id, "name": "UploadTest"}).json()["id"]

    evil_zip = _make_zip_bytes({"../../outside.py": "print('escape')"})
    resp = api_client.post(
        f"/api/v1/projects/{p_id}/assessments/upload-zip",
        headers=admin_hdr,
        files={"file": ("evil.zip", evil_zip, "application/zip")},
    )
    assert resp.status_code == 400
    assert "Path traversal" in resp.json()["detail"]

    logs = api_client.get("/api/v1/audit-logs", headers=admin_hdr).json()
    assert any(l["action"] == "assessment.malicious_archive_blocked" for l in logs)
EOF

# ------------------------------------------------------------------------------
# 8. Activate venv & Run Full Pytest Suite
# ------------------------------------------------------------------------------
if [[ -f ".venv/Scripts/activate" ]]; then
  # shellcheck disable=SC1091
  source .venv/Scripts/activate
elif [[ -f ".venv/bin/activate" ]]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

echo "==> Running full TIRscr acceptance test suite (Step 1 + Step 2)..."
pytest -v

echo ""
echo "==> Step 2 complete."
echo "    Run API: uvicorn app.main:app --app-dir backend --reload"
echo "    Swagger: http://127.0.0.1:8000/docs"