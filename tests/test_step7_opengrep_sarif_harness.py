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
from app.main import app
from app.schemas.finding import Confidence, Finding, Severity
from app.services.sarif_merge import correlate_and_deduplicate, parse_sarif_to_findings


def test_opengrep_and_gitleaks_command_builders(tmp_path: Path) -> None:
    orch = ScanOrchestrator()
    opts = ScanOptions(offline_mode=True, enable_taint_intrafile=True, scan_git_history=True)

    og_cmd = orch.build_sast_command("opengrep", tmp_path, opts)
    assert "--taint-intrafile" in og_cmd
    assert "--metrics=off" in og_cmd
    assert "--disable-version-check" in og_cmd

    rep = tmp_path / "gl.json"
    # Without .git folder -> --no-git must be included
    gl_no_git = orch.build_gitleaks_command(tmp_path, rep, scan_git_history=True)
    assert "--no-git" in gl_no_git

    # With .git folder -> scans Git commit history (no --no-git)
    (tmp_path / ".git").mkdir()
    gl_git = orch.build_gitleaks_command(tmp_path, rep, scan_git_history=True)
    assert "--no-git" not in gl_git


def test_cross_tool_correlation_merges_overlapping_engines() -> None:
    f1 = Finding(
        finding_id="TIR-SAST-0001",
        vulnerability_name="SQL Injection",
        severity=Severity.HIGH,
        cwe="CWE-89",
        owasp_mapping="A03:2021 - Injection",
        affected_file="app/db.py",
        line_start=42,
        line_end=42,
        code_snippet="cur.execute(f'SELECT * FROM t WHERE id={x}')",
        description="Opengrep SQLi",
        impact="DB compromise",
        attack_scenario="Inject SQL",
        recommendation="Use bound params",
        confidence=Confidence.MEDIUM,
        source_engine="Opengrep",
    )
    f2 = Finding(
        finding_id="TIR-AST-0001",
        vulnerability_name="SQL Injection (Dynamic Query)",
        severity=Severity.CRITICAL,
        cwe="CWE-89",
        owasp_mapping="A03:2021 - Injection",
        affected_file="app\\db.py",
        line_start=43,
        line_end=43,
        code_snippet="41 | def q(x):\n42 | cur.execute(f'SELECT * FROM t WHERE id={x}')\n43 | return cur.fetchall()",
        description="AST SQLi",
        impact="DB compromise",
        attack_scenario="Inject SQL",
        recommendation="Use bound params",
        confidence=Confidence.HIGH,
        source_engine="TIRscr-AST",
    )
    f3 = Finding(
        finding_id="TIR-SEC-0001",
        vulnerability_name="Hardcoded Key",
        severity=Severity.HIGH,
        cwe="CWE-798",
        owasp_mapping="A02:2021 - Cryptographic Failures",
        affected_file="app/config.py",
        line_start=10,
        line_end=10,
        code_snippet="KEY = '****'",
        description="Secret",
        impact="Access",
        attack_scenario="Leak",
        recommendation="Rotate",
        source_engine="Gitleaks",
        is_secret=True,
    )

    merged, stats = correlate_and_deduplicate([f1, f2, f3])
    assert stats == {"raw_count": 3, "deduped_count": 2, "merged_count": 1}
    assert merged[0].severity == Severity.CRITICAL
    assert merged[0].confidence == Confidence.HIGH
    assert merged[0].source_engine == "Opengrep + TIRscr-AST"


def test_external_sarif_import_and_merge_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "step7_sarif.db"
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

    sample_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ExternalScanner",
                        "rules": [
                            {
                                "id": "EXT-SQLI-1",
                                "shortDescription": {"text": "External SQL Injection"},
                                "properties": {"tags": ["CWE-89", "A03:2021"], "security-severity": "9.1"},
                            },
                            {
                                "id": "EXT-SSRF-2",
                                "shortDescription": {"text": "Server-Side Request Forgery"},
                                "properties": {"tags": ["CWE-918", "A10:2021"], "security-severity": "7.5"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "EXT-SQLI-1",
                        "level": "error",
                        "message": {"text": "SQL injection in app.py"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app.py"},
                                    "region": {"startLine": 12, "endLine": 12, "snippet": {"text": "cur.execute(f'...')"}},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "EXT-SSRF-2",
                        "level": "error",
                        "message": {"text": "Unvalidated URL fetch in proxy.py"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "proxy.py"},
                                    "region": {"startLine": 25, "endLine": 25},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }

    parsed = parse_sarif_to_findings(sample_sarif)
    assert len(parsed) == 2
    assert parsed[0].severity == Severity.CRITICAL
    assert parsed[0].cwe == "CWE-89"

    sample_repo = tmp_path / "repo"
    sample_repo.mkdir()
    (sample_repo / "app.py").write_text(
        "import sqlite3\n"
        "def q(uid):\n"
        "    c = sqlite3.connect(':memory:').cursor()\n"
        "    # pad lines to align line 12\n"
        "    a = 1\n    b = 2\n    d = 3\n    e = 4\n    f = 5\n    g = 6\n    h = 7\n"
        "    c.execute(f'SELECT * FROM u WHERE id={uid}')\n",
        encoding="utf-8",
    )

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

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "SarifClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "SarifProj"}).json()["id"]

            # 1. Baseline local scan finds SQLi at app.py:12
            base = client.post(
                f"/api/v1/projects/{p_id}/assessments/local",
                headers=hdr,
                json={"directory_path": str(sample_repo), "offline_mode": True},
            )
            assert base.status_code == 201
            a_id = base.json()["assessment_id"]

            # 2. Merge external SARIF into baseline -> SQLi merges (deduped), SSRF is added (+1)
            merge_resp = client.post(
                f"/api/v1/projects/{p_id}/assessments/import-sarif",
                headers=hdr,
                files={"file": ("external.sarif", json.dumps(sample_sarif).encode("utf-8"), "application/json")},
                data={"target_assessment_id": str(a_id)},
            )
            assert merge_resp.status_code == 201
            m_data = merge_resp.json()
            assert m_data["mode"] == "merged"
            assert m_data["correlation"]["merged_count"] == 1
            assert m_data["added_findings"] == 1

            findings = client.get(f"/api/v1/assessments/{a_id}/findings", headers=hdr).json()
            assert len(findings) == 2
            sqli = next(x for x in findings if x["affected_file"] == "app.py")
            assert "SARIF:ExternalScanner" in sqli["source_engine"]
            assert "TIRscr-AST" in sqli["source_engine"]
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_rule_test_harness_passes() -> None:
    root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, str(root / "scripts" / "rule_test_runner.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Rule test harness failed:\n{proc.stdout}\n{proc.stderr}"