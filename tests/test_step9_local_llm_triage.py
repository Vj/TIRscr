from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes import ai_triage as ai_triage_route
from app.api.routes import assessments as assessments_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.main import app
from app.services import local_llm_triage as triage_svc
from app.services.local_llm_triage import LocalLlmPolicyError, validate_loopback_endpoint


def test_local_llm_blocks_non_loopback_endpoints() -> None:
    assert validate_loopback_endpoint("http://127.0.0.1:11434/") == "http://127.0.0.1:11434"
    assert validate_loopback_endpoint("http://localhost:11434") == "http://localhost:11434"

    for remote in ("https://api.openai.com/v1", "http://10.0.0.5:11434", "http://192.168.1.50:11434"):
        with pytest.raises(LocalLlmPolicyError, match="Blocked non-local LLM endpoint"):
            validate_loopback_endpoint(remote)


def test_local_llm_triage_default_off_and_opt_in_audit_logged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "step9_llm.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    base_settings = Settings(
        workspace_dir=tmp_path / "ws",
        report_dir=tmp_path / "rep",
        enable_local_llm_triage=False,
    )
    monkeypatch.setattr(assessments_route, "settings", base_settings)
    monkeypatch.setattr(ai_triage_route, "settings", base_settings)
    app.dependency_overrides[get_db] = _override_get_db

    sample = tmp_path / "repo"
    sample.mkdir()
    (sample / "app.py").write_text("import pickle\npickle.loads(b'raw')\n", encoding="utf-8")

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

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "LlmClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "LlmProj"}).json()["id"]
            a_id = client.post(
                f"/api/v1/projects/{p_id}/assessments/local",
                headers=hdr,
                json={"directory_path": str(sample), "offline_mode": True},
            ).json()["assessment_id"]
            f_id = client.get(f"/api/v1/assessments/{a_id}/findings", headers=hdr).json()[0]["id"]

            # 1. Disabled by default -> 403 Forbidden
            off_resp = client.post(f"/api/v1/findings/{f_id}/triage/ai", headers=hdr, json={})
            assert off_resp.status_code == 403

            # 2. Opt-in enabled with mocked local Ollama response
            enabled_settings = Settings(
                workspace_dir=tmp_path / "ws",
                report_dir=tmp_path / "rep",
                enable_local_llm_triage=True,
                ollama_base_url="http://127.0.0.1:11434",
                ollama_model="qwen2.5-coder:7b",
            )
            monkeypatch.setattr(ai_triage_route, "settings", enabled_settings)

            class _FakeResponse:
                def raise_for_status(self) -> None:
                    return None

                def json(self) -> dict:
                    return {
                        "response": json.dumps(
                            {
                                "suggested_validation": "Confirmed",
                                "confidence": "High",
                                "rationale": "Untrusted pickle.loads() permits arbitrary code execution.",
                                "remediation_patch": "Replace pickle.loads with json.loads.",
                                "safe_poc_guidance": "Verify input source reaches pickle.loads without HMAC verification.",
                            }
                        )
                    }

            monkeypatch.setattr(triage_svc.httpx, "post", lambda *args, **kwargs: _FakeResponse())

            on_resp = client.post(f"/api/v1/findings/{f_id}/triage/ai", headers=hdr, json={})
            assert on_resp.status_code == 200
            body = on_resp.json()
            assert body["ai_assisted"] is True
            assert body["local_only"] is True
            assert body["suggested_validation"] == "Confirmed"

            # Verify audit log recorded local AI triage usage
            logs = client.get("/api/v1/audit-logs", headers=hdr).json()
            assert any(l["action"] == "ai_triage.local_ollama" for l in logs)
    finally:
        app.dependency_overrides.clear()
        engine.dispose()