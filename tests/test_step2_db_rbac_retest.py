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
