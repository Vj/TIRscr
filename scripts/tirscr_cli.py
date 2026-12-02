from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Set

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.engines.orchestrator import ScanOptions, ScanOrchestrator
from app.engines.reporter import export_reports
from app.services.local_ai_code_review import extract_git_diff, run_local_ai_diff_review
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


def _cmd_scan(args: argparse.Namespace) -> int:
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
    export_reports(
        result,
        out_dir,
        report_mode=args.report_mode,
        report_metadata={"client_name": args.client, "retest_diff": retest_diff},
    )

    print(
        f"[TIRscr] Scanned {result['project']['total_files']} files ({result['project']['total_loc']} LOC) -> "
        f"{len(all_findings)} total finding(s), {len(evaluated_findings)} evaluated."
    )
    print(f"[TIRscr] Reports written to: {out_dir.resolve()} (HTML, JSON, CSV, SARIF, SBOM, SPDX, VEX)")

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


def _cmd_review_diff(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: Target path does not exist: {target}", file=sys.stderr)
        return 1

    repo_dir: Path | None = None
    if target.is_file():
        diff_text = target.read_text(encoding="utf-8", errors="ignore")
    else:
        repo_dir = target
        diff_text = extract_git_diff(repo_dir, base_ref=args.base_ref)

    if not diff_text.strip():
        print("No diff changes found to review.")
        return 0

    ollama_url = args.ollama_url or os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    model = args.model or os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")

    review = run_local_ai_diff_review(
        diff_text=diff_text,
        repo_dir=repo_dir,
        base_url=ollama_url,
        model=model,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(review, indent=2), encoding="utf-8")

    s = review["summary"]
    print(
        f"[TIRscr Local AI Review ({model})] SemanticBugs={s['semantic_bugs_count']} | "
        f"BreakingChanges={s['breaking_changes_count']} | MissingTests={s['missing_tests_count']} | "
        f"Quality/Perf={s['quality_perf_count']}"
    )
    print(f"[TIRscr] Review JSON saved to: {out_path.resolve()}")
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tirscr",
        description="TIRscr Standalone CLI â€” Offline SAST/SCA Scanner & Local AI Diff Reviewer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a local source directory")
    scan_p.add_argument("target", help="Path to source code directory")
    scan_p.add_argument("--out", default="tirscr_cli_out", help="Output directory for reports")
    scan_p.add_argument("--report-mode", choices=["technical", "executive"], default="technical")
    scan_p.add_argument("--online", action="store_true", help="Allow online engine mode (default is offline)")
    scan_p.add_argument("--baseline", default="", help="Prior tirscr_report.json or SARIF file for diff-only gating")
    scan_p.add_argument(
        "--fail-on",
        choices=["Critical", "High", "Medium", "Low", "Informational", "None"],
        default="None",
    )
    scan_p.add_argument("--client", default="Authorized Client")

    rev_p = sub.add_parser("review-diff", help="Run localhost-only Ollama semantic, drift & test-coverage diff review")
    rev_p.add_argument("target", help="Path to local Git repository or unified .diff/.patch file")
    rev_p.add_argument("--base-ref", default="HEAD~1", help="Git base ref when target is a repository (default: HEAD~1)")
    rev_p.add_argument("--out", default="tirscr_cli_out/ai_diff_review.json", help="Output JSON file path")
    rev_p.add_argument("--ollama-url", default="", help="Loopback Ollama URL (default: http://127.0.0.1:11434)")
    rev_p.add_argument("--model", default="", help="Local Ollama model name (default: qwen2.5-coder:7b)")

    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    return _cmd_review_diff(args)


if __name__ == "__main__":
    raise SystemExit(main())