from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Set

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.engines.builtin_sast import BuiltinSastAnalyzer

RULEID_RE = re.compile(r"(?:#|//)\s*ruleid:\s*([A-Za-z0-9._-]+)")
OK_RE = re.compile(r"(?:#|//)\s*ok:\s*([A-Za-z0-9._-]+)")

REQUIRED_TOP_KEYS = {"id", "languages", "severity", "message", "metadata"}
REQUIRED_META_KEYS = {"cwe", "owasp", "remediation"}


def validate_yaml_rules(rules_dir: Path) -> List[str]:
    errors: List[str] = []
    seen_ids: Set[str] = set()
    yaml_files = sorted(rules_dir.glob("*.yaml")) + sorted(rules_dir.glob("*.yml"))
    if not yaml_files:
        return ["No YAML rule files found in rules/staarken/."]

    for yf in yaml_files:
        try:
            doc = yaml.safe_load(yf.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"{yf.name}: invalid YAML ({exc})")
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
            errors.append(f"{yf.name}: missing top-level 'rules' list")
            continue

        for rule in doc["rules"]:
            rid = rule.get("id", "<missing-id>")
            if rid in seen_ids:
                errors.append(f"{yf.name}: duplicate rule id '{rid}'")
            seen_ids.add(rid)

            missing_top = REQUIRED_TOP_KEYS - set(rule.keys())
            if missing_top:
                errors.append(f"{yf.name} [{rid}]: missing keys {sorted(missing_top)}")

            meta = rule.get("metadata") or {}
            missing_meta = REQUIRED_META_KEYS - set(meta.keys())
            if missing_meta:
                errors.append(f"{yf.name} [{rid}]: missing metadata keys {sorted(missing_meta)}")

    print(f"[Rule Governance] Validated {len(seen_ids)} rules across {len(yaml_files)} YAML files.")
    return errors


def validate_annotated_test_cases(tests_dir: Path) -> List[str]:
    errors: List[str] = []
    if not tests_dir.exists():
        return ["rules/tests directory missing."]

    analyzer = BuiltinSastAnalyzer()
    findings = analyzer.scan(tests_dir)

    # Index detected (rel_file, line_no) -> set of rule_ids
    detected: Dict[tuple[str, int], Set[str]] = {}
    for f in findings:
        key = (f.affected_file, f.line_start)
        detected.setdefault(key, set()).add(f.rule_id or "")

    total_expected = 0
    total_ok = 0

    for path in sorted(tests_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = str(path.relative_to(tests_dir)).replace("\\", "/")
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        for idx, line in enumerate(lines, start=1):
            m_req = RULEID_RE.search(line)
            if m_req:
                total_expected += 1
                expected_id = m_req.group(1)
                next_line = idx + 1
                found_ids = detected.get((rel, next_line), set())
                if expected_id not in found_ids:
                    errors.append(f"{rel}:{next_line} expected ruleid '{expected_id}', got {sorted(found_ids)}")

            m_ok = OK_RE.search(line)
            if m_ok:
                total_ok += 1
                ok_id = m_ok.group(1)
                next_line = idx + 1
                found_ids = detected.get((rel, next_line), set())
                if ok_id in found_ids:
                    errors.append(f"{rel}:{next_line} false positive on ok annotation '{ok_id}'")

    print(f"[Rule Harness] Checked {total_expected} 'ruleid:' and {total_ok} 'ok:' assertions.")
    return errors


def main() -> int:
    rules_dir = ROOT / "rules" / "staarken"
    tests_dir = ROOT / "rules" / "tests"

    all_errors = validate_yaml_rules(rules_dir) + validate_annotated_test_cases(tests_dir)

    if shutil.which("opengrep"):
        proc = subprocess.run(
            ["opengrep", "scan", "--validate", "--config", str(rules_dir), "--metrics=off"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            all_errors.append(f"opengrep --validate failed: {proc.stderr.strip()}")
        else:
            print("[Opengrep] Native rule schema validation passed.")

    if all_errors:
        print("RULE TEST HARNESS FAILED:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("RULE TEST HARNESS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())