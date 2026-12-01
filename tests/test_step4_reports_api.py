from __future__ import annotations

from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes import assessments as assessments_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.main import app


def test_at11_authenticated_report_download_and_user_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "step4_test.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(assessments_route, "settings", Settings(workspace_dir=tmp_path / "ws", report_dir=tmp_path / "rep"))
    app.dependency_overrides[get_db] = _override_get_db

    sample = tmp_path / "repo"
    sample.mkdir()
    (sample / "app.py").write_text('JWT_SECRET = "super_secret_jwt_key_12345"\n', encoding="utf-8")

    try:
        with TestClient(app) as client:
            client.post(
                "/api/v1/auth/bootstrap",
                json={
                    "username": "admin",
                    "email": "admin@staarken.local",
                    "full_name": "Admin",
                    "password": "AdminStrongPassword!2026",
                    "role": "admin",
                },
            )
            tok = client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "AdminStrongPassword!2026"},
            ).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}"}

            # Admin user listing works
            u_list = client.get("/api/v1/auth/users", headers=hdr)
            assert u_list.status_code == 200
            assert len(u_list.json()) == 1

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "ReportClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "ReportProj"}).json()["id"]

            scan = client.post(
                f"/api/v1/projects/{p_id}/assessments/local",
                headers=hdr,
                json={"directory_path": str(sample), "offline_mode": True, "report_mode": "technical"},
            )
            assert scan.status_code == 201
            a_id = scan.json()["assessment_id"]

            meta = client.get(f"/api/v1/assessments/{a_id}/reports", headers=hdr)
            assert meta.status_code == 200
            assert meta.json()["formats"]["html"]["available"] is True
            assert meta.json()["formats"]["sarif"]["available"] is True

            html_dl = client.get(f"/api/v1/assessments/{a_id}/reports/html", headers=hdr)
            assert html_dl.status_code == 200
            assert "Staarken InfoSec" in html_dl.text
    finally:
        app.dependency_overrides.clear()
        engine.dispose()