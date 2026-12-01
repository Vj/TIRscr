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


@router.get("/users")
def list_users(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> list[dict]:
    users = db.query(User).order_by(User.id.asc()).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
        }
        for u in users
    ]