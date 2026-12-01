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
from app.api.routes import git_scan as git_scan_route
from app.api.routes import reports as reports_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.engines.cicd_ai_analyzer import CicdAiAnalyzer
from app.engines.sbom import analyze_license_compliance, generate_cyclonedx_sbom, generate_cyclonedx_vex
from app.main import app
from app.services.git_ingest import GitIngestionError, validate_git_url

ROOT = Path(__file__).resolve().parent.parent


def test_cicd_and_ai_llm_offline_analyzer(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "deploy.yml").write_text(
        "name: Deploy\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - uses: someorg/custom-action@main\n"
        "      - run: echo ${{ github.event.issue.title }}\n",
        encoding="utf-8",
    )
    (tmp_path / "agent.py").write_text(
        'OPENAI_KEY = "sk-proj-1234567890ABCDEFGHIJKLMNOPQRST"\n'
        'msg = {"role": "system", "content": f"Help user: {user_input}"}\n'
        "eval(resp.choices[0].message.content)\n"
        "resp.set_cookie('sid', 'abc', httponly=False)\n",
        encoding="utf-8",
    )

    findings = CicdAiAnalyzer().scan(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "staarken.cicd.gha.write-all-permissions" in rule_ids
    assert "staarken.cicd.gha.unpinned-branch-action" in rule_ids
    assert "staarken.cicd.gha.script-injection" in rule_ids
    assert "staarken.ai.llm.unsafe-eval-output" in rule_ids
    assert "staarken.ai.llm.system-prompt-injection" in rule_ids
    assert "staarken.ai.llm.hardcoded-provider-key" in rule_ids
    assert "staarken.python.session.insecure-cookie" in rule_ids

    # Verify AI provider key is masked in snippet
    key_finding = next(f for f in findings if f.rule_id == "staarken.ai.llm.hardcoded-provider-key")
    assert "1234567890ABCDEFGHIJ" not in key_finding.code_snippet


def test_license_compliance_and_cyclonedx_vex_generation(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "copyleft-pkg", "version": "1.2.0", "license": "AGPL-3.0-only", "dependencies": {"express": "4.19.2"}}),
        encoding="utf-8",
    )
    sbom = generate_cyclonedx_sbom(tmp_path, project_name="LicProj")
    lic = analyze_license_compliance(sbom)
    assert lic["copyleft_risk_count"] == 1
    assert lic["copyleft_risks"][0]["license"] == "AGPL-3.0-only"

    sample_findings = [
        {"finding_id": "TIR-SCA-0001", "rule_id": "CVE-2024-1111", "cwe": "CWE-1395", "severity": "Critical", "validation_status": "Confirmed", "remediation_status": "Open", "source_engine": "OSV-Scanner", "description": "RCE", "recommendation": "Upgrade"},
        {"finding_id": "TIR-SCA-0002", "rule_id": "CVE-2024-2222", "cwe": "CWE-1395", "severity": "Medium", "validation_status": "False Positive", "remediation_status": "Open", "source_engine": "OSV-Scanner", "description": "Unreachable", "recommendation": "None"},
    ]
    vex = generate_cyclonedx_vex(sbom, sample_findings, project_name="LicProj")
    assert vex["bomFormat"] == "CycloneDX"
    assert vex["specVersion"] == "1.5"
    states = {v["id"]: v["analysis"]["state"] for v in vex["vulnerabilities"]}
    assert states["CVE-2024-1111"] == "exploitable"
    assert states["CVE-2024-2222"] == "not_affected"


def test_git_url_validation_and_offline_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert validate_git_url("https://github.com/staarken/sample-app.git") == "https://github.com/staarken/sample-app.git"

    for bad_url in (
        "file:///etc/passwd",
        "http://github.com/org/repo.git",
        "https://user:pass@github.com/org/repo.git",
        "https://127.0.0.1/internal.git",
        "https://169.254.169.254/latest/meta-data",
        "-uext::sh -c id",
    ):
        with pytest.raises(GitIngestionError):
            validate_git_url(bad_url)

    db_file = tmp_path / "step11_git.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    ts = Settings(workspace_dir=tmp_path / "ws", report_dir=tmp_path / "rep", offline_mode=True, allow_external_network=False)
    monkeypatch.setattr(assessments_route, "settings", ts)
    monkeypatch.setattr(git_scan_route, "settings", ts)
    monkeypatch.setattr(reports_route, "settings", ts)
    app.dependency_overrides[get_db] = _override_get_db

    try:
        with TestClient(app) as client:
            client.post(
                "/api/v1/auth/bootstrap",
                json={"username": "admin", "email": "admin@staarken.local", "full_name": "Admin", "password": "AdminStrongPassword!2026", "role": "admin"},
            )
            tok = client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminStrongPassword!2026"}).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}"}

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "GitClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "GitProj"}).json()["id"]

            # Offline mode strictly blocks remote Git cloning (403)
            blocked = client.post(
                f"/api/v1/projects/{p_id}/assessments/git",
                headers=hdr,
                json={"repository_url": "https://github.com/staarken/demo.git"},
            )
            assert blocked.status_code == 403

            # Verify formal branded report regeneration with cover page + retest diff + VEX download
            v1 = tmp_path / "v1"
            v1.mkdir()
            (v1 / "app.py").write_text("import pickle\npickle.loads(b'1')\n", encoding="utf-8")
            v2 = tmp_path / "v2"
            v2.mkdir()
            (v2 / "app.py").write_text("import json\njson.loads('{}')\n", encoding="utf-8")

            a1 = client.post(f"/api/v1/projects/{p_id}/assessments/local", headers=hdr, json={"directory_path": str(v1), "offline_mode": True}).json()["assessment_id"]
            a2 = client.post(f"/api/v1/projects/{p_id}/assessments/local", headers=hdr, json={"directory_path": str(v2), "offline_mode": True}).json()["assessment_id"]

            regen = client.post(
                f"/api/v1/assessments/{a2}/reports/regenerate",
                headers=hdr,
                json={
                    "report_mode": "technical",
                    "client_name": "Acme Bank Ltd.",
                    "scope": "Phase 1 Retest of Payment Core",
                    "baseline_assessment_id": a1,
                },
            )
            assert regen.status_code == 200
            html_dl = client.get(f"/api/v1/assessments/{a2}/reports/html", headers=hdr)
            assert html_dl.status_code == 200
            assert "Acme Bank Ltd." in html_dl.text
            assert "Phase 1 Retest of Payment Core" in html_dl.text
            assert "Retesting &amp; Remediation Status" in html_dl.text

            vex_dl = client.get(f"/api/v1/assessments/{a2}/reports/vex", headers=hdr)
            assert vex_dl.status_code == 200
            assert vex_dl.json()["bomFormat"] == "CycloneDX"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_standalone_cli_with_baseline_diff_gate(tmp_path: Path) -> None:
    cli = str(ROOT / "scripts" / "tirscr_cli.py")

    # Baseline repo has 1 Critical finding (pickle.loads)
    repo_v1 = tmp_path / "repo_v1"
    repo_v1.mkdir()
    (repo_v1 / "app.py").write_text("import pickle\npickle.loads(b'x')\n", encoding="utf-8")
    out_v1 = tmp_path / "out_v1"

    p1 = subprocess.run([sys.executable, cli, "scan", str(repo_v1), "--out", str(out_v1)], capture_output=True, text=True, check=False)
    assert p1.returncode == 0, p1.stderr
    baseline_json = out_v1 / "tirscr_report.json"
    assert baseline_json.exists()
    assert (out_v1 / "vex.cdx.json").exists()

    # Re-scan same repo with --baseline and --fail-on High -> 0 NEW findings => exit 0
    p_same = subprocess.run(
        [sys.executable, cli, "scan", str(repo_v1), "--out", str(tmp_path / "out_same"), "--baseline", str(baseline_json), "--fail-on", "High"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_same.returncode == 0, f"Expected pass with 0 new findings: {p_same.stdout}\n{p_same.stderr}"

    # Introduce a NEW Critical finding (eval) -> --baseline + --fail-on High => exit 2
    repo_v2 = tmp_path / "repo_v2"
    repo_v2.mkdir()
    (repo_v2 / "app.py").write_text("import pickle\npickle.loads(b'x')\neval('1+1')\n", encoding="utf-8")
    p_fail = subprocess.run(
        [sys.executable, cli, "scan", str(repo_v2), "--out", str(tmp_path / "out_fail"), "--baseline", str(baseline_json), "--fail-on", "High"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_fail.returncode == 2
    assert "TIRscr Gate FAILED" in p_fail.stderr