from __future__ import annotations

import argparse
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.engines.orchestrator import ScanOptions, ScanOrchestrator


def generate_synthetic_codebase(dest: Path, num_files: int, lines_per_file: int) -> None:
    src = dest / "src"
    src.mkdir(parents=True, exist_ok=True)
    for idx in range(num_files):
        ext = (".py", ".js", ".java", ".php")[idx % 4]
        if ext == ".py":
            body = [f"def helper_{idx}_{j}(x):\n    return x + {j}\n" for j in range(max(1, lines_per_file // 2))]
            if idx % 25 == 0:
                body.append("import pickle\ndef load_item(b): return pickle.loads(b)\n")
        elif ext == ".js":
            body = [f"function f_{idx}_{j}(a) {{ return a + {j}; }}\n" for j in range(lines_per_file)]
        elif ext == ".java":
            body = [f"public class Mod{idx} {{\n"] + [f"  int v{j} = {j};\n" for j in range(max(1, lines_per_file - 2))] + ["}\n"]
        else:
            body = ["<?php\n"] + [f"$v{j} = {j};\n" for j in range(max(1, lines_per_file - 2))] + ["?>\n"]
        (src / f"module_{idx:04d}{ext}").write_text("".join(body), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="TIRscr Large-Codebase Performance Benchmark (AT-17).")
    parser.add_argument("--files", type=int, default=200)
    parser.add_argument("--lines-per-file", type=int, default=100)
    parser.add_argument("--write-doc", action="store_true", help="Write docs/PERFORMANCE_REPORT.md")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="tirscr_perf_") as tmp:
        repo = Path(tmp)
        generate_synthetic_codebase(repo, args.files, args.lines_per_file)

        orch = ScanOrchestrator()
        t0 = time.perf_counter()
        result = orch.run_scan(repo, ScanOptions(offline_mode=True, enable_sca=False, enable_iac=False))
        elapsed = time.perf_counter() - t0

        total_files = result["project"]["total_files"]
        total_loc = result["project"]["total_loc"]
        findings_count = len(result["findings"])
        loc_per_sec = total_loc / elapsed if elapsed > 0 else 0.0

        print(
            f"[AT-17 Perf] Files={total_files} | LOC={total_loc} | Findings={findings_count} | "
            f"Elapsed={elapsed:.2f}s | Throughput={loc_per_sec:,.0f} LOC/sec"
        )

        if args.write_doc:
            doc = f"""# TIRscr Performance Benchmark Report (AT-17)

**Generated (UTC):** {datetime.now(timezone.utc).isoformat()}
**Mode:** Offline Built-in Multi-Language Engine

| Metric | Measured Result |
| :--- | :--- |
| Synthetic Files Scanned | {total_files} |
| Total Lines of Code (LOC) | {total_loc:,} |
| Findings Detected | {findings_count} |
| Total Scan Time | {elapsed:.2f} seconds |
| **Throughput** | **{loc_per_sec:,.0f} LOC / second** |
"""
            out = ROOT / "docs" / "PERFORMANCE_REPORT.md"
            out.write_text(doc, encoding="utf-8")
            print(f"Performance report saved to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())