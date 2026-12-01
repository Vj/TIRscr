from __future__ import annotations

import json
import plistlib
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from offline_bundle_build import build_offline_bundle
from offline_bundle_import import BundleVerificationError, import_offline_bundle

from app.api.routes import assessments as assessments_route
from app.core.config import Settings
from app.db.session import Base, get_db
from app.engines.endpoint_extractor import extract_attack_surface
from app.engines.mobile_analyzer import MobileAnalyzer
from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.engines.reporter import export_reports
from app.main import app
from app.services.compliance import map_cwe_to_compliance


def test_signed_offline_bundle_build_verify_and_tamper_rejection(tmp_path: Path) -> None:
    src = tmp_path / "staging"
    (src / "rules" / "staarken").mkdir(parents=True)
    (src / "db_cache" / "osv").mkdir(parents=True)
    (src / "rules" / "staarken" / "sample.yaml").write_text("rules: []\n", encoding="utf-8")
    (src / "db_cache" / "osv" / "feed.json").write_text('{"vulns": []}', encoding="utf-8")

    bundle_path = tmp_path / "out" / "bundle.zip"
    key = "StaarkenSuperSecretSigningKey2026!"
    build_offline_bundle(source_root=src, output_zip=bundle_path, signing_key=key)
    assert bundle_path.exists()

    # 1. Valid import succeeds and stamps fresh metadata
    airgap = tmp_path / "airgap"
    meta = import_offline_bundle(bundle_zip=bundle_path, target_root=airgap, signing_key=key)
    assert meta["bundle_verified"] is True
    assert (airgap / "rules" / "staarken" / "sample.yaml").exists()
    assert (airgap / "db_cache" / "osv" / "feed.json").exists()

    fresh_settings = Settings(db_cache_dir=airgap / "db_cache")
    loaded = fresh_settings.load_db_metadata()
    assert loaded["is_stale"] is False
    assert loaded["osv_db_age_days"] == 0

    # 2. Wrong signing key fails
    with pytest.raises(BundleVerificationError, match="Signature verification failed"):
        import_offline_bundle(bundle_zip=bundle_path, target_root=tmp_path / "bad_key", signing_key="WrongKey1234567890")

    # 3. Tampered payload file fails SHA-256 verification
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(bundle_path, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename.endswith("feed.json"):
                data = b'{"vulns": ["TAMPERED"]}'
            zout.writestr(item, data)

    with pytest.raises(BundleVerificationError, match="SHA-256 mismatch"):
        import_offline_bundle(bundle_zip=tampered, target_root=tmp_path / "bad_hash", signing_key=key)


def test_stale_db_red_banner_in_metadata_and_html_report(tmp_path: Path) -> None:
    stale_cache = tmp_path / "db_cache"
    stale_cache.mkdir()
    old_date = (datetime.now(timezone.utc) - timedelta(days=25)).strftime("%Y-%m-%dT%H:%M:%SZ")
    (stale_cache / "metadata.json").write_text(
        json.dumps({"osv_db_version": "osv-old", "osv_db_updated_at": old_date, "semgrep_rules_version": "1.0"}),
        encoding="utf-8",
    )

    s = Settings(db_cache_dir=stale_cache, db_stale_threshold_days=14)
    meta = s.load_db_metadata()
    assert meta["is_stale"] is True
    assert meta["osv_db_age_days"] >= 24

    scan_payload = {
        "project": {"project_name": "Demo", "total_files": 1, "total_loc": 10, "languages": {"Python": 1}, "frameworks": []},
        "offline_mode": True,
        "db_metadata": meta,
        "findings": [],
    }
    reps = export_reports(scan_payload, tmp_path / "rep", report_mode="technical")
    html = Path(reps["html"]).read_text(encoding="utf-8")
    assert "STALE VULNERABILITY DATABASE WARNING" in html
    assert "banner-stale" in html


def test_entry_point_extractor_multi_framework(tmp_path: Path) -> None:
    (tmp_path / "api.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "@app.get('/api/users/{user_id}')\n"
        "def get_user(user_id: int, user=Depends(get_current_user)):\n"
        "    return user_id\n"
        "@app.post('/api/public/login')\n"
        "def login():\n"
        "    return {}\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.js").write_text(
        "router.delete('/orders/:orderId', authenticate, deleteOrder);\n"
        "app.get('/health', healthHandler);\n",
        encoding="utf-8",
    )
    (tmp_path / "Ctrl.java").write_text(
        "@PreAuthorize(\"hasRole('ADMIN')\")\n"
        "@PostMapping(\"/admin/transfer/{acctId}\")\n"
        "public void transfer() {}\n",
        encoding="utf-8",
    )
    (tmp_path / "web.php").write_text(
        "Route::get('/invoices/{id}', [InvoiceController::class, 'show'])->middleware('auth');\n",
        encoding="utf-8",
    )

    surface = extract_attack_surface(tmp_path)
    assert surface["total_endpoints"] == 6
    assert surface["endpoints_without_visible_auth"] == 2
    by_path = {ep["path"]: ep for ep in surface["endpoints"]}
    assert by_path["/api/users/{user_id}"]["auth_detected"] is True
    assert by_path["/api/users/{user_id}"]["params"] == ["user_id"]
    assert by_path["/api/public/login"]["auth_detected"] is False
    assert by_path["/orders/:orderId"]["auth_detected"] is True
    assert by_path["/admin/transfer/{acctId}"]["auth_detected"] is True
    assert by_path["/invoices/{id}"]["auth_detected"] is True


def test_mobile_manifest_and_info_plist_security_checks(tmp_path: Path) -> None:
    # Vulnerable AndroidManifest.xml + Info.plist
    vuln_dir = tmp_path / "mobile_vuln"
    vuln_dir.mkdir()
    (vuln_dir / "AndroidManifest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">\n'
        '  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">\n'
        '    <activity android:name=".MainActivity" android:exported="true">\n'
        '      <intent-filter><action android:name="android.intent.action.MAIN" /></intent-filter>\n'
        '    </activity>\n'
        '    <provider android:name=".SecretProvider" android:exported="true" />\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )
    plist_data = {
        "CFBundleIdentifier": "com.demo.ios",
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSExceptionDomains": {
                "legacy.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True},
            },
        },
    }
    (vuln_dir / "Info.plist").write_bytes(plistlib.dumps(plist_data))

    findings = MobileAnalyzer().scan(vuln_dir)
    rule_ids = {f.rule_id for f in findings}
    assert "tirscr.android.manifest.debuggable" in rule_ids
    assert "tirscr.android.manifest.allow-backup" in rule_ids
    assert "tirscr.android.manifest.cleartext-traffic" in rule_ids
    assert "tirscr.android.manifest.exported-provider" in rule_ids
    assert "tirscr.ios.plist.ats-disabled" in rule_ids
    assert "tirscr.ios.plist.ats-domain-exception" in rule_ids

    # Hardened manifests yield zero findings
    safe_dir = tmp_path / "mobile_safe"
    safe_dir.mkdir()
    (safe_dir / "AndroidManifest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.safe">\n'
        '  <application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">\n'
        '    <provider android:name=".SecretProvider" android:exported="false" />\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )
    (safe_dir / "Info.plist").write_bytes(plistlib.dumps({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False}}))
    assert MobileAnalyzer().scan(safe_dir) == []


def test_compliance_and_attack_surface_api_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    comp_sqli = map_cwe_to_compliance("CWE-89")
    assert "pci_dss_4" in comp_sqli
    assert "iso_27001_2022" in comp_sqli
    assert "dpdp_2025" in comp_sqli
    assert "rbi_dpsc" in comp_sqli
    assert "owasp_asvs" in comp_sqli

    db_file = tmp_path / "step8_api.db"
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

    sample_repo = tmp_path / "app_repo"
    sample_repo.mkdir()
    (sample_repo / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "import sqlite3\n"
        "app = FastAPI()\n"
        "@app.get('/items/{item_id}')\n"
        "def get_item(item_id: str):\n"
        "    cur = sqlite3.connect(':memory:').cursor()\n"
        "    cur.execute(f'SELECT * FROM items WHERE id={item_id}')\n"
        "    return cur.fetchall()\n",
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

            c_id = client.post("/api/v1/clients", headers=hdr, json={"name": "CompClient"}).json()["id"]
            p_id = client.post("/api/v1/projects", headers=hdr, json={"client_id": c_id, "name": "CompProj"}).json()["id"]

            scan = client.post(
                f"/api/v1/projects/{p_id}/assessments/local",
                headers=hdr,
                json={"directory_path": str(sample_repo), "offline_mode": True, "report_mode": "technical"},
            )
            assert scan.status_code == 201
            a_id = scan.json()["assessment_id"]

            surf = client.get(f"/api/v1/assessments/{a_id}/attack-surface", headers=hdr)
            assert surf.status_code == 200
            assert surf.json()["total_endpoints"] == 1
            assert surf.json()["endpoints"][0]["path"] == "/items/{item_id}"

            comp = client.get(f"/api/v1/assessments/{a_id}/compliance", headers=hdr)
            assert comp.status_code == 200
            frameworks = comp.json()["frameworks"]
            assert "pci_dss_4" in frameworks
            assert "iso_27001_2022" in frameworks
            assert "dpdp_2025" in frameworks
            assert "rbi_dpsc" in frameworks
    finally:
        app.dependency_overrides.clear()
        engine.dispose()