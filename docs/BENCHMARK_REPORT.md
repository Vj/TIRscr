# TIRscr Detection Accuracy & Benchmark Report

**Generated (UTC):** 2026-12-01T17:05:45.438195+00:00
**Engine Under Test:** TIRscr Built-in Phase 1 AST/Contextual SAST Engine (Offline Mode)
**Corpus:** Controlled Phase 1 Vulnerable & Secure Pairs (`Python`, `Java`, `JavaScript/TypeScript`, `PHP`)

## Summary Metrics

| Metric | Value |
| :--- | :--- |
| Expected Vulnerable Cases | 18 |
| True Positives (TP) | 18 |
| False Negatives (FN) | 0 |
| False Positives on Secure Corpus (FP) | 0 |
| **Recall (Detection Coverage)** | **100.0%** |
| **Precision** | **100.0%** |

## Language-Wise Benchmark Breakdown

| Benchmark File | Expected Findings | Detected Findings | Status |
| :--- | :---: | :---: | :---: |
| `vuln_python.py` | 5 | 5 | PASS |
| `VulnApp.java` | 5 | 5 | PASS |
| `vuln_node.js` | 4 | 4 | PASS |
| `vuln_app.php` | 4 | 4 | PASS |

## Secure Corpus Verification (False-Positive Test)

- Files scanned: `safe_python.py`, `SafeApp.java`, `safe_node.js`, `safe_app.php`
- False positives triggered: **0**

## External Benchmark Integration Guidance (SOW Section 10.1)

To evaluate TIRscr against full OWASP repositories (OWASP Benchmark, NodeGoat, WebGoat) in Docker mode with Semgrep + Gitleaks + OSV-Scanner + Checkov enabled:
1. Start the hardened Docker stack (`docker compose up --build -d`).
2. Clone target benchmark repo into a local directory or upload its ZIP archive via the TIRscr dashboard.
3. Export SARIF 2.1.0 from **Reports & Retesting** and score against the OWASP Benchmark expected-results CSV.
