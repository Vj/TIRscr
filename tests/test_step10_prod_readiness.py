from __future__ import annotations

import gzip
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes import assessments as assessments_route
from app.api.routes import evidence as evidence_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.main import app
from app.services.threat_intel import ThreatIntelIndex

ROOT = Path(__file__).resolve().parent.parent


def test_opengrep_interfile_and_osv_v2_offline_command_builders(tmp_path: Path) -> None:
    orch = ScanOrchestrator(db_cache_dir=tmp_path / "db_cache")
    opts = ScanOptions(offline_mode=True, enable_taint_intrafile=True, enable_interfile=True)

    og_cmd = orch.build_sast_command("opengrep", tmp_path, opts)
    assert "--taint-intrafile" in og_cmd
    assert "--enable-interfile" in og_cmd

    osv_cmd, osv_env = orch.build_osv_command_and_env(tmp_path, offline_mode=True)
    assert osv_cmd[:3] == ["osv-scanner", "scan", "source"]
    assert "--offline" in osv_cmd
    assert osv_env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == str((tmp_path / "db_cache" / "osv").resolve())
    assert osv_env["OSV_SCALIBR_LOCAL_DB_CACHE_DIRECTORY"] == str((tmp_path / "db_cache" / "osv").resolve())


def test_kev_and_epss_risk_prioritization_escalates_sca_severity(tmp_path: Path) -> None:
    intel_dir = tmp_path / "intel"
    intel_dir.mkdir()
    (intel_dir / "kev.json").write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2023-45803",
                        "dateAdded": "2024-01-10",
                        "dueDate": "2024-01-31",
                        "knownRansomwareCampaignUse": "Known",
                        "shortDescription": "Actively exploited redirect leak",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    epss_content = (
        "#model_version:v2026.06.15,score_date:2026-12-01\n"
        "cve,epss,percentile\n"
        "CVE-2023-45803,0.92,0.99\n"
        "CVE-2024-99999,0.68,0.95\n"
    )
    with gzip.open(intel_dir / "epss.csv.gz", "wt", encoding="utf-8") as fh:
        fh.write(epss_content)

    idx = ThreatIntelIndex(intel_dir)
    e1 = idx.enrich_cve("CVE-2023-45803")
    assert e1["in_kev"] is True
    assert e1["risk_priority"] == "CRITICAL_ACTIVE_EXPLOIT"
    assert e1["epss_score"] == pytest.approx(0.92)

    e2 = idx.enrich_cve("CVE-2024-99999")
    assert e2["in_kev"] is False
    assert e2["risk_priority"] == "HIGH_EXPLOIT_PROBABILITY"

    osv_payload = json.dumps(
        {
            "results": [
                {
                    "source": {"path": str(tmp_path / "requirements.txt")},
                    "packages": [
                        {
                            "package": {"name": "urllib3", "version": "1.26.4", "ecosystem": "PyPI"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-demo",
                                    "aliases": ["CVE-2023-45803"],
                                    "summary": "Header leakage",
                                    "database_specific": {"severity": "MEDIUM"},
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    findings = ScanOrchestrator.parse_osv_json(osv_payload, tmp_path, intel_index=idx)
    assert len(findings) == 1
    # Escalated from MEDIUM -> Critical due to CISA KEV + EPSS 0.92
    assert findings[0].severity.value == "Critical"
    assert "CISA KEV" in findings[0].vulnerability_name
    assert "EPSS=0.92" in findings[0].description


def test_finding_evidence_upload_download_rbac_and_delete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "step10_ev.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    ts = Settings(workspace_dir=tmp_path / "ws", report_dir=tmp_path / "rep", evidence_dir=tmp_path / "ev")
    monkeypatch.setattr(assessments_route, "settings", ts)
    monkeypatch.setattr(evidence_route, "settings", ts)
    app.dependency_overrides[get_db] = _override_get_db

    sample = tmp_path / "repo"
    sample.mkdir()
    (sample / "app.py").write_text("import pickle\npickle.loads(b'x')\n", encoding="utf-8")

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

            # Create unassigned analyst to verify RBAC block
            client.post(
                "/api/v1/auth/users",
                headers=hdr,
                json={
                    "username": "other_analyst",
                    "email": "other@staarken.local",
                    "full_name": "Other",
                    "password": "OtherStrongPassword!2026",
                    "role": "analyst",
                },
            )
            other_tok = client.post(
                "/api/v1/auth/login",
                json={"username": "other_analyst", "password": "OtherStrongPassword!2026"},
            ).json()["access_token"]
            other_hdr = {"Authorization": f"Bearer {other_tok}"}

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "EvClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "EvProj"}).json()["id"]
            a_id = client.post(
                f"/api/v1/projects/{p_id}/assessments/local",
                headers=hdr,
                json={"directory_path": str(sample), "offline_mode": True},
            ).json()["assessment_id"]
            f_id = client.get(f"/api/v1/assessments/{a_id}/findings", headers=hdr).json()[0]["id"]

            # Disallowed executable extension rejected
            bad = client.post(
                f"/api/v1/findings/{f_id}/evidence",
                headers=hdr,
                files={"file": ("payload.exe", b"MZ", "application/octet-stream")},
            )
            assert bad.status_code == 400

            # Allowed log evidence succeeds
            up = client.post(
                f"/api/v1/findings/{f_id}/evidence",
                headers=hdr,
                files={"file": ("repro.log", b"GET /vuln HTTP/1.1\n200 OK", "text/plain")},
                data={"caption": "HTTP reproduction trace"},
            )
            assert up.status_code == 201
            ev_id = up.json()["id"]
            assert len(up.json()["sha256"]) == 64

            # Unassigned analyst denied access to evidence download
            denied = client.get(f"/api/v1/evidence/{ev_id}/download", headers=other_hdr)
            assert denied.status_code == 403

            # Admin downloads and securely deletes evidence
            dl = client.get(f"/api/v1/evidence/{ev_id}/download", headers=hdr)
            assert dl.status_code == 200
            assert b"GET /vuln" in dl.content

            rm = client.delete(f"/api/v1/evidence/{ev_id}", headers=hdr)
            assert rm.status_code == 200
            assert client.get(f"/api/v1/findings/{f_id}/evidence", headers=hdr).json() == []
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_alembic_upgrade_head_creates_all_tables(tmp_path: Path) -> None:
    mig_db = tmp_path / "alembic_verify.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{mig_db.as_posix()}"

    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"alembic upgrade failed:\n{proc.stdout}\n{proc.stderr}"

    conn = sqlite3.connect(str(mig_db))
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    finally:
        conn.close()

    expected = {
        "users", "clients", "projects", "project_memberships",
        "assessments", "findings", "finding_history", "audit_logs",
        "scan_jobs", "finding_evidence", "alembic_version",
    }
    assert expected.issubset(tables)


def test_encrypted_backup_and_restore_powershell(tmp_path: Path) -> None:
    pwsh = shutil.which("powershell") or shutil.which("pwsh")
    if not pwsh:
        pytest.skip("PowerShell not available on non-Windows runner")

    fake_root = tmp_path / "src_root"
    (fake_root / "rules" / "staarken").mkdir(parents=True)
    (fake_root / "storage" / "evidence").mkdir(parents=True)
    (fake_root / "db_cache").mkdir(parents=True)
    (fake_root / "tirscr_local.db").write_bytes(b"SQLITE_DUMMY_CONTENT")
    (fake_root / "rules" / "staarken" / "r.yaml").write_text("rules: []\n", encoding="utf-8")
    (fake_root / "db_cache" / "metadata.json").write_text('{"osv_db_version": "v1"}', encoding="utf-8")

    bk_file = tmp_path / "backups" / "tirscr.enc"
    restore_dir = tmp_path / "restored"
    script = str(ROOT / "scripts" / "backup_restore.ps1")

    p1 = subprocess.run(
        [
            pwsh, "-ExecutionPolicy", "Bypass", "-File", script,
            "-Action", "backup", "-Passphrase", "StrongBackupPass!2026",
            "-BackupFile", str(bk_file), "-SourceRoot", str(fake_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p1.returncode == 0, f"Backup failed:\n{p1.stdout}\n{p1.stderr}"
    assert bk_file.exists()

    # Wrong passphrase must fail HMAC verification
    bad = subprocess.run(
        [
            pwsh, "-ExecutionPolicy", "Bypass", "-File", script,
            "-Action", "restore", "-Passphrase", "WrongPassphrase!9999",
            "-BackupFile", str(bk_file), "-RestoreDir", str(tmp_path / "bad_restore"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0

    # Valid passphrase restores intact files
    p2 = subprocess.run(
        [
            pwsh, "-ExecutionPolicy", "Bypass", "-File", script,
            "-Action", "restore", "-Passphrase", "StrongBackupPass!2026",
            "-BackupFile", str(bk_file), "-RestoreDir", str(restore_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p2.returncode == 0, f"Restore failed:\n{p2.stdout}\n{p2.stderr}"
    assert (restore_dir / "tirscr_local.db").read_bytes() == b"SQLITE_DUMMY_CONTENT"
    assert (restore_dir / "rules" / "staarken" / "r.yaml").exists()