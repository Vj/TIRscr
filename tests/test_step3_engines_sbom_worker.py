from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes import assessments as assessments_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.engines.orchestrator import ScanOrchestrator
from app.engines.sbom import generate_cyclonedx_sbom
from app.main import app


def test_sbom_cyclonedx_generation_multi_ecosystem(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\nrequests>=2.31.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"express": "^4.19.2", "lodash": "4.17.21"}}),
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-starter-web</artifactId><version>3.3.0</version></dependency></dependencies></project>",
        encoding="utf-8",
    )

    sbom = generate_cyclonedx_sbom(tmp_path, project_name="MultiStackApp")
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    purls = {c["purl"] for c in sbom["components"]}
    assert "pkg:pypi/flask@3.0.0" in purls
    assert "pkg:npm/express@4.19.2" in purls
    assert "pkg:maven/org.springframework.boot/spring-boot-starter-web@3.3.0" in purls


def test_at05_gitleaks_parser_masks_secret(tmp_path: Path) -> None:
    sample = json.dumps(
        [
            {
                "Description": "AWS Access Key",
                "StartLine": 14,
                "EndLine": 14,
                "Match": 'AWS_KEY = "AKIA1234567890ABCDEF"',
                "Secret": "AKIA1234567890ABCDEF",
                "File": "src/aws.py",
                "RuleID": "aws-access-token",
            }
        ]
    )
    findings = ScanOrchestrator.parse_gitleaks_json(sample, tmp_path)
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-798"
    assert "AKIA1234567890ABCDEF" not in findings[0].code_snippet
    assert "AKIA**************EF" in findings[0].code_snippet


def test_at06_osv_parser_extracts_cve_and_fixed_version(tmp_path: Path) -> None:
    sample = json.dumps(
        {
            "results": [
                {
                    "source": {"path": str(tmp_path / "requirements.txt")},
                    "packages": [
                        {
                            "package": {"name": "urllib3", "version": "1.26.4", "ecosystem": "PyPI"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-test-0001",
                                    "aliases": ["CVE-2023-45803"],
                                    "summary": "Header leakage on cross-origin redirect",
                                    "database_specific": {"severity": "HIGH"},
                                    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.26.18"}]}]}],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    findings = ScanOrchestrator.parse_osv_json(sample, tmp_path)
    assert len(findings) == 1
    assert "CVE-2023-45803" in findings[0].vulnerability_name
    assert findings[0].severity.value == "High"
    assert "1.26.18" in findings[0].recommendation


def test_checkov_iac_parser(tmp_path: Path) -> None:
    sample = json.dumps(
        {
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_DOCKER_2",
                        "check_name": "Ensure that HEALTHCHECK instructions have been added to container images",
                        "file_path": "/Dockerfile",
                        "file_line_range": [1, 12],
                        "resource": "Dockerfile",
                        "severity": "MEDIUM",
                    }
                ]
            }
        }
    )
    findings = ScanOrchestrator.parse_checkov_json(sample, tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "CKV_DOCKER_2"
    assert findings[0].affected_file == "Dockerfile"


def test_at17_async_scan_job_and_sbom_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "async_test.db"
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

    sample_repo = tmp_path / "sample_repo"
    sample_repo.mkdir()
    (sample_repo / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
    (sample_repo / "app.py").write_text('API_KEY = "sk_live_ASYNC_SECRET_99999"\n', encoding="utf-8")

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

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "AsyncClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "AsyncProj"}).json()["id"]

            q_resp = client.post(
                f"/api/v1/projects/{p_id}/assessments/async",
                headers=hdr,
                json={"directory_path": str(sample_repo), "offline_mode": True, "report_mode": "technical"},
            )
            assert q_resp.status_code == 202
            job_id = q_resp.json()["job_id"]

            j_resp = client.get(f"/api/v1/jobs/{job_id}", headers=hdr)
            assert j_resp.status_code == 200
            j_data = j_resp.json()
            assert j_data["status"] == "completed"
            assert j_data["progress_pct"] == 100
            assert j_data["assessment_id"] is not None

            sbom_resp = client.get(f"/api/v1/assessments/{j_data['assessment_id']}/sbom", headers=hdr)
            assert sbom_resp.status_code == 200
            assert sbom_resp.json()["bomFormat"] == "CycloneDX"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()