from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.engines.builtin_sast import BuiltinSastAnalyzer


def main() -> int:
    vuln_dir = ROOT / "tests" / "fixtures" / "benchmark" / "vulnerable"
    safe_dir = ROOT / "tests" / "fixtures" / "benchmark" / "secure"

    analyzer = BuiltinSastAnalyzer()
    vuln_findings = analyzer.scan(vuln_dir)
    safe_findings = analyzer.scan(safe_dir)

    expected_vuln_counts = {
        "vuln_python.py": 5,
        "VulnApp.java": 5,
        "vuln_node.js": 4,
        "vuln_app.php": 4,
    }

    by_file: dict[str, int] = {}
    for f in vuln_findings:
        by_file[f.affected_file] = by_file.get(f.affected_file, 0) + 1

    total_expected = sum(expected_vuln_counts.values())
    tp = sum(min(by_file.get(k, 0), exp) for k, exp in expected_vuln_counts.items())
    fn = total_expected - tp
    fp = len(safe_findings)
    recall = (tp / total_expected * 100.0) if total_expected else 0.0
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0

    rows = []
    for fname, exp in expected_vuln_counts.items():
        det = by_file.get(fname, 0)
        rows.append(f"| `{fname}` | {exp} | {det} | {'PASS' if det >= exp else 'FAIL'} |")

    report = f"""# TIRscr Detection Accuracy & Benchmark Report

**Generated (UTC):** {datetime.now(timezone.utc).isoformat()}
**Engine Under Test:** TIRscr Built-in Phase 1 AST/Contextual SAST Engine (Offline Mode)
**Corpus:** Controlled Phase 1 Vulnerable & Secure Pairs (`Python`, `Java`, `JavaScript/TypeScript`, `PHP`)

## Summary Metrics

| Metric | Value |
| :--- | :--- |
| Expected Vulnerable Cases | {total_expected} |
| True Positives (TP) | {tp} |
| False Negatives (FN) | {fn} |
| False Positives on Secure Corpus (FP) | {fp} |
| **Recall (Detection Coverage)** | **{recall:.1f}%** |
| **Precision** | **{precision:.1f}%** |

## Language-Wise Benchmark Breakdown

| Benchmark File | Expected Findings | Detected Findings | Status |
| :--- | :---: | :---: | :---: |
{chr(10).join(rows)}

## Secure Corpus Verification (False-Positive Test)

- Files scanned: `safe_python.py`, `SafeApp.java`, `safe_node.js`, `safe_app.php`
- False positives triggered: **{fp}**

## External Benchmark Integration Guidance (SOW Section 10.1)

To evaluate TIRscr against full OWASP repositories (OWASP Benchmark, NodeGoat, WebGoat) in Docker mode with Semgrep + Gitleaks + OSV-Scanner + Checkov enabled:
1. Start the hardened Docker stack (`docker compose up --build -d`).
2. Clone target benchmark repo into a local directory or upload its ZIP archive via the TIRscr dashboard.
3. Export SARIF 2.1.0 from **Reports & Retesting** and score against the OWASP Benchmark expected-results CSV.
"""
    out_file = ROOT / "docs" / "BENCHMARK_REPORT.md"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(report, encoding="utf-8")
    print(f"Benchmark report written to {out_file} (TP={tp}/{total_expected}, FP={fp})")
    return 0 if (fn == 0 and fp == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())