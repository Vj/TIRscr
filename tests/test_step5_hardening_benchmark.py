from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes import assessments as assessments_route
from app.api.routes import hardening as hardening_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.engines.builtin_sast import BuiltinSastAnalyzer
from app.main import app

BENCH_ROOT = Path(__file__).parent / "fixtures" / "benchmark"


def test_at04_at07_at08_benchmark_phase1_true_positives_and_zero_false_positives() -> None:
    analyzer = BuiltinSastAnalyzer()
    vuln_findings = analyzer.scan(BENCH_ROOT / "vulnerable")
    safe_findings = analyzer.scan(BENCH_ROOT / "secure")

    assert len(safe_findings) == 0, f"Unexpected false positives: {[f.vulnerability_name for f in safe_findings]}"

    files_detected = {f.affected_file for f in vuln_findings}
    assert {"vuln_python.py", "VulnApp.java", "vuln_node.js", "vuln_app.php"}.issubset(files_detected)
    assert len(vuln_findings) >= 18

    for f in vuln_findings:
        assert f.line_start >= 1
        assert f.cwe.startswith("CWE-")
        assert "2021" in f.owasp_mapping
        assert len(f.code_snippet.strip()) > 0


def test_at16_security_headers_and_secure_workspace_purge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "hardening.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    test_settings = Settings(workspace_dir=tmp_path / "ws", report_dir=tmp_path / "rep")
    monkeypatch.setattr(assessments_route, "settings", test_settings)
    monkeypatch.setattr(hardening_route, "settings", test_settings)
    app.dependency_overrides[get_db] = _override_get_db

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("src/app.py", "import pickle\npickle.loads(b'x')\n")

    try:
        with TestClient(app) as client:
            h = client.get("/health")
            assert h.status_code == 200
            assert h.headers.get("x-content-type-options") == "nosniff"
            assert h.headers.get("x-frame-options") == "DENY"
            assert h.headers.get("cache-control") == "no-store"
            assert "default-src 'none'" in h.headers.get("content-security-policy", "")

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

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "HardeningClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "PurgeProj"}).json()["id"]

            up = client.post(
                f"/api/v1/projects/{p_id}/assessments/upload-zip",
                headers=hdr,
                files={"file": ("code.zip", buf.getvalue(), "application/zip")},
            )
            assert up.status_code == 201
            assert up.json()["findings_count"] >= 1
            assert len(list((tmp_path / "ws").glob(f"proj_{p_id}_*"))) == 1

            purge = client.delete(f"/api/v1/projects/{p_id}/workspaces", headers=hdr)
            assert purge.status_code == 200
            assert purge.json()["removed_dirs"] == 1
            assert purge.json()["wiped_files"] >= 1
            assert len(list((tmp_path / "ws").glob(f"proj_{p_id}_*"))) == 0

            logs = client.get("/api/v1/audit-logs", headers=hdr).json()
            assert any(l["action"] == "workspace.secure_purge" for l in logs)
    finally:
        app.dependency_overrides.clear()
        engine.dispose()