from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes import ai_code_review as review_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.main import app
from app.services import local_ai_code_review as review_svc
from app.services.local_ai_code_review import build_ast_codebase_context, extract_modified_files_from_diff

ROOT = Path(__file__).resolve().parent.parent


def test_phase1_taint_rules_enable_interfile() -> None:
    doc = yaml.safe_load((ROOT / "rules" / "staarken" / "phase1_taint.yaml").read_text(encoding="utf-8"))
    for rule in doc["rules"]:
        opts = rule.get("options") or {}
        assert opts.get("taint_interfile") is True


def test_ast_codebase_context_and_diff_review_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "payment.py").write_text(
        "import threading\n"
        "def process_batch(items: list[str], balance: int) -> int:\n"
        "    return balance - len(items)\n",
        encoding="utf-8",
    )

    sample_diff = (
        "--- a/payment.py\n"
        "+++ b/payment.py\n"
        "@@ -1,3 +1,5 @@\n"
        " import threading\n"
        "+SHARED_CACHE = {}\n"
        " def process_batch(items: list[str], balance: int) -> int:\n"
        "+    SHARED_CACHE[items[0]] = balance\n"
        "     return balance - len(items)\n"
    )
    mods = extract_modified_files_from_diff(sample_diff)
    assert mods == ["payment.py"]

    ctx = build_ast_codebase_context(repo, mods)
    assert "def process_batch(items, balance)" in ctx
    assert "threading" in ctx

    db_file = tmp_path / "step14.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(review_route, "settings", Settings(enable_local_llm_triage=False))
    app.dependency_overrides[get_db] = _override_get_db

    try:
        with TestClient(app) as client:
            client.post(
                "/api/v1/auth/bootstrap",
                json={"username": "admin", "email": "admin@staarken.local", "full_name": "Admin", "password": "AdminStrongPassword!2026", "role": "admin"},
            )
            tok = client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminStrongPassword!2026"}).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}"}

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "DiffClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "DiffProj"}).json()["id"]

            # 1. Disabled by default -> 403
            off = client.post(f"/api/v1/projects/{p_id}/review/diff", headers=hdr, json={"diff_text": sample_diff})
            assert off.status_code == 403

            # 2. Opt-in enabled with mocked local Ollama response
            monkeypatch.setattr(
                review_route,
                "settings",
                Settings(enable_local_llm_triage=True, ollama_base_url="http://127.0.0.1:11434", ollama_model="qwen2.5-coder:7b"),
            )

            class _FakeOllamaResp:
                def raise_for_status(self) -> None:
                    return None

                def json(self) -> dict:
                    return {
                        "response": json.dumps(
                            {
                                "semantic_and_concurrency_bugs": [
                                    {
                                        "file": "payment.py",
                                        "line_hint": 4,
                                        "severity": "High",
                                        "issue": "IndexError on empty items list and unsynchronized mutation of module-global SHARED_CACHE.",
                                        "recommendation": "Guard empty items and synchronize cache writes with a threading.Lock.",
                                    }
                                ],
                                "architectural_drift_and_breaking_changes": [],
                                "missing_test_coverage": [
                                    {
                                        "target_function": "process_batch",
                                        "test_type": "unit",
                                        "scenario": "Empty items list passed to process_batch",
                                        "suggested_test_outline": "def test_process_batch_empty(): assert process_batch([], 100) == 100",
                                    }
                                ],
                                "code_quality_and_performance": [],
                            }
                        )
                    }

            monkeypatch.setattr(review_svc.httpx, "post", lambda *args, **kwargs: _FakeOllamaResp())

            ok = client.post(
                f"/api/v1/projects/{p_id}/review/diff",
                headers=hdr,
                json={"diff_text": sample_diff, "repository_path": str(repo)},
            )
            assert ok.status_code == 200
            body = ok.json()
            assert body["local_only"] is True
            assert body["summary"]["semantic_bugs_count"] == 1
            assert body["summary"]["missing_tests_count"] == 1

            logs = client.get("/api/v1/audit-logs", headers=hdr).json()
            assert any(l["action"] == "ai_code_review.diff" for l in logs)
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_cli_review_diff_with_loopback_mock_server(tmp_path: Path) -> None:
    class _MockOllamaHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            payload = {
                "response": json.dumps(
                    {
                        "semantic_and_concurrency_bugs": [{"file": "x.py", "line_hint": 2, "severity": "Medium", "issue": "Edge case", "recommendation": "Fix"}],
                        "architectural_drift_and_breaking_changes": [],
                        "missing_test_coverage": [{"target_function": "fn", "test_type": "unit", "scenario": "Null input", "suggested_test_outline": "assert fn(None) is None"}],
                        "code_quality_and_performance": [],
                    }
                )
            }
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), _MockOllamaHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        diff_file = tmp_path / "change.diff"
        diff_file.write_text("--- a/x.py\n+++ b/x.py\n@@ -1 +1,2 @@\n def fn(a):\n+    return a.strip()\n", encoding="utf-8")
        out_json = tmp_path / "review.json"

        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "tirscr_cli.py"),
                "review-diff",
                str(diff_file),
                "--out",
                str(out_json),
                "--ollama-url",
                f"http://127.0.0.1:{port}",
                "--model",
                "qwen2.5-coder:7b",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert out_json.exists()
        res = json.loads(out_json.read_text(encoding="utf-8"))
        assert res["summary"]["semantic_bugs_count"] == 1
        assert res["summary"]["missing_tests_count"] == 1
    finally:
        server.shutdown()
        server.server_close()