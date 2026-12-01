from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Set

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.engines.reporter import export_reports
from app.services.retest import compute_finding_fingerprint
from app.services.sarif_merge import parse_sarif_to_findings

SEV_ORDER = {"Informational": 1, "Low": 2, "Medium": 3, "High": 4, "Critical": 5}


def _load_baseline_fingerprints(baseline_path: Path) -> Set[str]:
    raw = json.loads(baseline_path.read_text(encoding="utf-8"))
    fps: Set[str] = set()

    if "runs" in raw and isinstance(raw["runs"], list):
        findings = [f.model_dump() for f in parse_sarif_to_findings(raw)]
    else:
        findings = raw.get("findings", [])

    for f in findings:
        fps.add(
            compute_finding_fingerprint(
                rule_id=f.get("rule_id"),
                vulnerability_name=str(f.get("vulnerability_name", "")),
                affected_file=str(f.get("affected_file", "")),
                code_snippet=str(f.get("code_snippet", "")),
            )
        )
    return fps


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tirscr",
        description="TIRscr Standalone CLI â€” Offline Source Code Security Scanner with Baseline Diff Gating",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a local source directory")
    scan_p.add_argument("target", help="Path to source code directory")
    scan_p.add_argument("--out", default="tirscr_cli_out", help="Output directory for reports (HTML/PDF/JSON/CSV/SARIF/SBOM/VEX)")
    scan_p.add_argument("--report-mode", choices=["technical", "executive"], default="technical")
    scan_p.add_argument("--online", action="store_true", help="Allow online engine mode (default is strictly offline)")
    scan_p.add_argument("--baseline", default="", help="Path to previous tirscr_report.json or SARIF file for diff-only gating")
    scan_p.add_argument(
        "--fail-on",
        choices=["Critical", "High", "Medium", "Low", "Informational", "None"],
        default="None",
        help="Exit with code 2 if any finding (or NEW finding when --baseline is set) meets/exceeds this severity",
    )
    scan_p.add_argument("--client", default="Authorized Client", help="Client name for branded cover page")

    args = parser.parse_args(argv)
    target_dir = Path(args.target)
    if not target_dir.exists() or not target_dir.is_dir():
        print(f"ERROR: Target directory does not exist: {target_dir}", file=sys.stderr)
        return 1

    orch = ScanOrchestrator()
    result = orch.run_scan(target_dir, ScanOptions(offline_mode=not args.online))
    all_findings: List[Dict] = result.get("findings", [])

    retest_diff = None
    evaluated_findings = all_findings

    if args.baseline:
        base_path = Path(args.baseline)
        if not base_path.exists():
            print(f"ERROR: Baseline file not found: {base_path}", file=sys.stderr)
            return 1
        base_fps = _load_baseline_fingerprints(base_path)
        current_fps: Set[str] = set()
        new_findings: List[Dict] = []
        outstanding_findings: List[Dict] = []

        for f in all_findings:
            fp = compute_finding_fingerprint(
                rule_id=f.get("rule_id"),
                vulnerability_name=str(f.get("vulnerability_name", "")),
                affected_file=str(f.get("affected_file", "")),
                code_snippet=str(f.get("code_snippet", "")),
            )
            current_fps.add(fp)
            if fp in base_fps:
                outstanding_findings.append(f)
            else:
                new_findings.append(f)

        fixed_count = len(base_fps - current_fps)
        retest_diff = {
            "summary": {
                "fixed_count": fixed_count,
                "outstanding_count": len(outstanding_findings),
                "new_count": len(new_findings),
            },
            "fixed": [],
            "outstanding": outstanding_findings,
            "new": new_findings,
        }
        evaluated_findings = new_findings
        print(
            f"[TIRscr Baseline Diff] Fixed={fixed_count} | Outstanding={len(outstanding_findings)} | New={len(new_findings)}"
        )

    out_dir = Path(args.out)
    reports = export_reports(
        result,
        out_dir,
        report_mode=args.report_mode,
        report_metadata={"client_name": args.client, "retest_diff": retest_diff},
    )

    print(
        f"[TIRscr] Scanned {result['project']['total_files']} files ({result['project']['total_loc']} LOC) -> "
        f"{len(all_findings)} total finding(s), {len(evaluated_findings)} evaluated."
    )
    print(f"[TIRscr] Reports written to: {out_dir.resolve()} (HTML, JSON, CSV, SARIF, SBOM, VEX)")

    if args.fail_on != "None":
        min_rank = SEV_ORDER[args.fail_on]
        breaches = [f for f in evaluated_findings if SEV_ORDER.get(f["severity"], 0) >= min_rank]
        if breaches:
            print(
                f"[TIRscr Gate FAILED] {len(breaches)} finding(s) >= {args.fail_on} severity.",
                file=sys.stderr,
            )
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())