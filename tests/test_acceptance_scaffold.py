from __future__ import annotations

import json
import zipfile
from pathlib import Path
import pytest

from app.core.security import ArchiveSecurityError, mask_secret, safe_extract_zip
from app.engines.language_detector import analyze_project
from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.engines.reporter import export_reports

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "vuln_sample"


def test_at01_at16_safe_zip_and_zipslip_protection(tmp_path: Path) -> None:
    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("src/app.py", "print('hello')")

    extracted = safe_extract_zip(good_zip, tmp_path / "out_good")
    assert (extracted / "src" / "app.py").exists()

    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../escaped.txt", "pwned")

    with pytest.raises(ArchiveSecurityError):
        safe_extract_zip(evil_zip, tmp_path / "out_evil")


def test_at02_at03_language_and_framework_detection() -> None:
    inv = analyze_project(FIXTURE_DIR)
    assert inv.languages.get("Python") == 1
    assert "Flask" in inv.frameworks
    assert any(m["ecosystem"] == "PyPI" for m in inv.dependency_manifests)


def test_at05_secret_detection_and_masking() -> None:
    assert mask_secret("AKIA1234567890ABCDEF") == "AKIA**************EF"
    orch = ScanOrchestrator()
    res = orch.run_scan(FIXTURE_DIR, ScanOptions(offline_mode=True, enable_sast=False, enable_sca=False, enable_iac=False))
    assert len(res["findings"]) >= 1
    assert "TEST_SECRET_VALUE" not in res["findings"][0]["code_snippet"]


def test_at11_at12_offline_reporting_formats(tmp_path: Path) -> None:
    orch = ScanOrchestrator()
    res = orch.run_scan(FIXTURE_DIR, ScanOptions(offline_mode=True))
    reports = export_reports(res, tmp_path / "reports", report_mode="technical")

    assert Path(reports["json"]).exists()
    assert Path(reports["csv"]).exists()
    assert Path(reports["sarif"]).exists()
    assert Path(reports["html"]).exists()

    html_content = Path(reports["html"]).read_text(encoding="utf-8")
    assert "OFFLINE (Local Cache)" in html_content
    assert "Staarken InfoSec" in html_content

    sarif_data = json.loads(Path(reports["sarif"]).read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
