from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes import assessments as assessments_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.engines.sbom import generate_cyclonedx_sbom, generate_spdx_sbom
from app.main import app

ROOT = Path(__file__).resolve().parent.parent


def test_transitive_lockfiles_and_spdx_export(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "version": "1.0.0"},
                    "node_modules/express": {"version": "4.19.2", "license": "MIT"},
                    "node_modules/express/node_modules/qs": {"version": "6.11.0", "license": "BSD-3-Clause"},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "monolog/monolog", "version": "v3.6.0", "license": ["MIT"]}]}),
        encoding="utf-8",
    )
    (tmp_path / "build.gradle").write_text(
        "dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "App.csproj").write_text(
        '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>',
        encoding="utf-8",
    )

    cdx = generate_cyclonedx_sbom(tmp_path, project_name="LockProj")
    purls = {c["purl"] for c in cdx["components"]}
    assert "pkg:npm/qs@6.11.0" in purls
    assert "pkg:composer/monolog/monolog@3.6.0" in purls
    assert "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" in purls
    assert "pkg:nuget/Newtonsoft.Json@13.0.3" in purls

    spdx = generate_spdx_sbom(cdx, project_name="LockProj")
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert len(spdx["packages"]) == len(cdx["components"])


def test_pii_detection_masking_and_tirscr_ignore_suppression(tmp_path: Path) -> None:
    (tmp_path / "seed_data.py").write_text(
        'test_pan = "ABCDE1234F"\n'
        'API_KEY = "sk_live_SUPPRESS_ME_123456"\n',
        encoding="utf-8",
    )
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / "ignored_dir" / "bad.py").write_text("import pickle\npickle.loads(b'x')\n", encoding="utf-8")

    orch = ScanOrchestrator()
    res_raw = orch.run_scan(tmp_path, ScanOptions(offline_mode=True, extra_excludes=["ignored_dir"]))
    names = [f["vulnerability_name"] for f in res_raw["findings"]]
    assert any("PAN" in n for n in names)
    # Excluded directory must produce zero findings
    assert not any("ignored_dir" in f["affected_file"] for f in res_raw["findings"])
    # Raw PAN must be masked
    pan_f = next(f for f in res_raw["findings"] if "PAN" in f["vulnerability_name"])
    assert "ABCDE1234F" not in pan_f["code_snippet"]

    # Add .tirscr-ignore suppressing PAN rule
    (tmp_path / ".tirscr-ignore").write_text("tirscr.pii.pan\n", encoding="utf-8")
    res_sup = orch.run_scan(tmp_path, ScanOptions(offline_mode=True, extra_excludes=["ignored_dir"]))
    assert res_sup["suppressed_count"] >= 1
    assert not any("PAN" in f["vulnerability_name"] for f in res_sup["findings"])


def test_single_file_scan_and_spdx_download_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "step12_sf.db"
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

    try:
        with TestClient(app) as client:
            client.post(
                "/api/v1/auth/bootstrap",
                json={"username": "admin", "email": "admin@staarken.local", "full_name": "Admin", "password": "AdminStrongPassword!2026", "role": "admin"},
            )
            tok = client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminStrongPassword!2026"}).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}"}

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "SingleFileClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "SingleFileProj"}).json()["id"]

            resp = client.post(
                f"/api/v1/projects/{p_id}/assessments/upload-file",
                headers=hdr,
                files={"file": ("handler.py", b"import subprocess\nsubprocess.run('ls', shell=True)\n", "text/x-python")},
                data={"offline_mode": "true", "report_mode": "technical"},
            )
            assert resp.status_code == 201
            a_id = resp.json()["assessment_id"]
            assert resp.json()["findings_count"] >= 1

            spdx_dl = client.get(f"/api/v1/assessments/{a_id}/reports/spdx", headers=hdr)
            assert spdx_dl.status_code == 200
            assert spdx_dl.json()["spdxVersion"] == "SPDX-2.3"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_healthcheck_and_perf_benchmark_scripts() -> None:
    p_health = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "healthcheck.py"), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_health.returncode == 0, p_health.stderr
    health_data = json.loads(p_health.stdout)
    assert health_data["staarken_rules_count"] >= 27

    p_perf = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "perf_benchmark.py"), "--files", "20", "--lines-per-file", "50"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_perf.returncode == 0, p_perf.stderr
    assert "[AT-17 Perf]" in p_perf.stdout