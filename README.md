# TIRscr - Threat Intelligence & Review (Source Code Review)

In-house Source Code Security Review & Assessment Platform developed for **Staarken InfoSec**.

## Capabilities
- **Multi-Engine Scanning:** Semgrep SAST + built-in offline Python AST/contextual Phase 1 analyzer, Gitleaks + masked secrets detector, OSV-Scanner SCA, Checkov IaC, and CycloneDX 1.5 SBOM generation.
- **Strict Offline & Online Modes:** Core scanning runs with zero external network transmission (`OFFLINE_MODE=true`, `--metrics=off`, `--offline`, `--skip-download`) with explicit vulnerability database version/timestamp transparency.
- **Enterprise Governance:** PBKDF2-SHA256 authentication, JWT sessions, RBAC (`admin`, `lead_analyst`, `analyst`, `viewer`), project-level access segregation, immutable audit logs, ZipSlip/ZipBomb guards, HTTP security headers, and zero-overwrite workspace purging.
- **Assessment Lifecycle:** Finding triage (Confirmed / False Positive), status change history, deterministic fingerprint-based retest comparison (Fixed / Outstanding / New), and Staarken-branded HTML, PDF, JSON, CSV, SARIF 2.1.0, and SBOM exports.

## Quick Start (Windows PowerShell)

    # 1. Start FastAPI Backend
    .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload

    # 2. Start React Dashboard (in a second terminal)
    cd frontend
    npm run dev

    # 3. Run Acceptance & Benchmark Test Suite
    .\.venv\Scripts\python.exe -m pytest -v

## Full Docker Deployment (PostgreSQL + Redis + Celery Worker + Scanners + WeasyPrint PDF)

    docker compose up --build -d

## Documentation
- `docs/ARCHITECTURE_AND_SRS.md`
- `docs/LANGUAGE_COVERAGE_MATRIX.md`
- `docs/DEPLOYMENT_AND_USER_MANUAL.md`
- `docs/SECURITY_TESTING_REPORT.md`
- `docs/BENCHMARK_REPORT.md`