# TIRscr Programming Language & Vulnerability Coverage Matrix

## Phase 1 Core Languages (Active Detection + Benchmark Verified)

| Vulnerability Category | CWE | OWASP 2021 | Python | Java | JavaScript / TypeScript | PHP |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| SQL Injection | CWE-89 | A03 | AST + Semgrep | Context + Semgrep | Semgrep | Context + Semgrep |
| OS Command Injection | CWE-78 | A03 | AST + Semgrep | Context + Semgrep | Context + Semgrep | Context + Semgrep |
| Cross-Site Scripting (XSS) | CWE-79 | A03 | Semgrep | Semgrep | Context + Semgrep | Context + Semgrep |
| Dynamic Code Execution | CWE-95 | A03 | AST | Semgrep | Context + Semgrep | Semgrep |
| Insecure Deserialization | CWE-502 | A08 | AST + Semgrep | Context + Semgrep | Semgrep | Context |
| Weak Cryptography / TLS | CWE-328/295 | A02 | AST + Semgrep | Context + Semgrep | Semgrep | Semgrep |
| XXE / XML Security | CWE-611 | A05 | Semgrep | Context | Semgrep | Semgrep |
| Security Misconfiguration | CWE-489/942 | A05 | AST + Semgrep | Semgrep | Context | Semgrep |
| Hardcoded Secrets | CWE-798/321 | A02 | Gitleaks + Baseline | Gitleaks + Baseline | Gitleaks + Baseline | Gitleaks + Baseline |
| Vulnerable Dependencies | CWE-1395 | A06 | OSV + SBOM (PyPI) | OSV + SBOM (Maven) | OSV + SBOM (npm) | OSV + SBOM (Composer) |

## Phase 2 & Phase 3 Roadmap Readiness
- **Language Detection & LOC Inventory Active Today:** C#, Go, Kotlin, Swift, Objective-C, C, C++, Ruby, Dart (`backend/app/engines/language_detector.py`).
- **Rule Extension:** Drop new YAML rule files into `rules/staarken/` without modifying backend code.