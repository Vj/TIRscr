from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.core.config import settings


def _engine_version(cmd: list[str]) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return out[0][:80] if out else "installed"
    except Exception:
        return "installed"


def count_staarken_rules(rules_dir: Path) -> int:
    total = 0
    for yf in list(rules_dir.glob("*.yaml")) + list(rules_dir.glob("*.yml")):
        try:
            doc = yaml.safe_load(yf.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
                total += len(doc["rules"])
        except Exception:
            pass
    return total


def main() -> int:
    parser = argparse.ArgumentParser(description="TIRscr operational healthcheck (engines, rule count, DB freshness).")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--strict-freshness", action="store_true", help="Exit 2 if offline vulnerability DB is stale.")
    args = parser.parse_args()

    meta = settings.load_db_metadata()
    engines = {
        "opengrep": _engine_version(["opengrep", "--version"]),
        "semgrep": _engine_version(["semgrep", "--version"]),
        "gitleaks": _engine_version(["gitleaks", "version"]),
        "osv-scanner": _engine_version(["osv-scanner", "--version"]),
        "checkov": _engine_version(["checkov", "--version"]),
    }
    report = {
        "status": "degraded_stale_db" if meta.get("is_stale") else "healthy",
        "offline_mode": settings.offline_mode,
        "local_llm_triage_enabled": settings.enable_local_llm_triage,
        "staarken_rules_count": count_staarken_rules(ROOT / "rules" / "staarken"),
        "db_metadata": meta,
        "engines": engines,
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"TIRscr Health: {report['status'].upper()} | Offline={report['offline_mode']} | Rules={report['staarken_rules_count']}")
        print(f"DB Version: {meta.get('osv_db_version')} | Age: {meta.get('osv_db_age_days')} day(s) | Stale: {meta.get('is_stale')}")
        if meta.get("is_stale"):
            print(f"WARNING: {meta.get('stale_warning')}")
        for name, ver in engines.items():
            print(f"  - {name:12s}: {ver or 'NOT INSTALLED ON HOST (use Docker worker)'}")

    if args.strict_freshness and meta.get("is_stale"):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())