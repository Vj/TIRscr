# TIRscr - Threat Intelligence & Review (Source Code Review)

**Version:** 1.6.0 | **Prepared for:** Staarken InfoSec

TIRscr is an in-house Source Code Security Review and Assessment Platform designed for offline/air-gapped and online security consulting workflows.

## Key Capabilities
- **Multi-Engine Analysis:** Opengrep v2 (LGPL-2.1, `--taint-intrafile` & `--enable-interfile`) + built-in offline Python AST and Java/JS/TS/PHP contextual SAST, Gitleaks + masked secrets/PII detector (with `.tirscr-ignore` suppression), OSV-Scanner v2 SCA enriched with CISA KEV and FIRST EPSS, Checkov IaC, AndroidManifest/iOS Info.plist mobile analyzer, and CI/CD + AI/LLM rulepacks.
- **SBOM, VEX & Compliance:** Generates CycloneDX 1.5 SBOM, SPDX 2.3 SBOM, CycloneDX 1.5 VEX, copyleft license alerts (GPL/AGPL/SSPL), API entry-point/attack-surface inventory, and mappings to CWE, OWASP Top 10/ASVS/MASVS, PCI DSS v4.0, ISO 27001:2022, DPDP Act/Rules 2025, and RBI DPSC.
- **Enterprise Governance & Security:** PBKDF2-SHA256 authentication, JWT sessions, 4-tier RBAC (`admin`, `lead_analyst`, `analyst`, `viewer`), project-level access segregation, immutable audit logs, ZipSlip/ZipBomb guards, Git SSRF protection, zero-overwrite workspace deletion, encrypted AES-256-CBC + HMAC-SHA256 backups, and network-isolated Docker scanner workers.
- **Assessment Lifecycle & Reporting:** Finding triage (Confirmed / False Positive), status history, evidence attachments, optional localhost-only Ollama AI triage (off by default), deterministic retest diff (Fixed / Outstanding / New), and Staarken-branded HTML, PDF, JSON, CSV, SARIF 2.1.0, SBOM, SPDX, and VEX deliverables.

---

## CLI Command Reference (Windows PowerShell)

All commands below assume your working directory is the repository root (`tirscr\`).

### 1. Environment Setup & Database Migrations

Create and activate the virtual environment, install dependencies, and initialize the database schema:

    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    .\.venv\Scripts\python.exe -m pip install --upgrade pip
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m alembic upgrade head

Install and build the React dashboard (requires Node.js 20+):

    cd frontend
    npm install
    npm run build
    cd ..

### 2. Running TIRscr Locally (API + React Dashboard)

Start the FastAPI backend (Terminal 1):

    .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload

Start the React consultant UI (Terminal 2):

    cd frontend
    npm run dev

Access points:
- **Consultant Dashboard:** `http://127.0.0.1:5173` (click **First-Time Setup** on initial launch to create the admin user)
- **Swagger / OpenAPI Docs:** `http://127.0.0.1:8000/docs`
- **Health Endpoint:** `http://127.0.0.1:8000/health`

Optional: enable localhost-only Ollama AI triage before starting `uvicorn` (never sends data off `127.0.0.1`):

    $env:ENABLE_LOCAL_LLM_TRIAGE = "true"
    $env:OLLAMA_BASE_URL = "http://127.0.0.1:11434"
    $env:OLLAMA_MODEL = "qwen2.5-coder:7b"
    .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload

### 3. Standalone Scanner CLI (`tirscr_cli.py`)

Run an offline source code scan and export HTML, JSON, CSV, SARIF, CycloneDX SBOM, SPDX, and VEX reports:

    .\.venv\Scripts\python.exe scripts\tirscr_cli.py scan tests\fixtures\vuln_sample --out tirscr_cli_out --client "Acme Corp"

Generate an Executive Summary report:

    .\.venv\Scripts\python.exe scripts\tirscr_cli.py scan C:\path\to\repo --out tirscr_exec_out --report-mode executive --client "Acme Corp"

CI/CD quality gate (exit code `2` if any finding is High or Critical):

    .\.venv\Scripts\python.exe scripts\tirscr_cli.py scan C:\path\to\repo --out tirscr_ci_out --fail-on High

Baseline diff-only CI gate (exit code `2` ONLY if **new** High/Critical findings were introduced since the baseline scan):

    .\.venv\Scripts\python.exe scripts\tirscr_cli.py scan C:\path\to\repo --out tirscr_retest_out --baseline tirscr_cli_out\tirscr_report.json --fail-on High

Run in online mode (when explicitly authorized):

    .\.venv\Scripts\python.exe scripts\tirscr_cli.py scan C:\path\to\repo --out tirscr_online_out --online

CLI flags summary (`tirscr_cli.py scan <target>`):

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--out <dir>` | `tirscr_cli_out` | Output folder for HTML, PDF, JSON, CSV, SARIF, SBOM, SPDX, VEX |
| `--report-mode` | `technical` | `technical` (full findings + snippets) or `executive` |
| `--client <name>` | `Authorized Client` | Client name printed on the Staarken cover page |
| `--baseline <file>` | none | Prior `tirscr_report.json` or `.sarif` file for Fixed/Open/New diff |
| `--fail-on <sev>` | `None` | Fail with exit code `2` at or above `Critical`, `High`, `Medium`, `Low`, `Informational` |
| `--online` | `false` (offline) | Permit online scanner flags instead of strict offline mode |

### 4. Offline Intelligence Bundles (Air-Gapped Updates)

On an **online staging machine**, download real OSV ecosystem feeds, CISA KEV, and FIRST EPSS scores and immediately build a signed bundle:

    .\.venv\Scripts\python.exe scripts\fetch_online_intel.py --ecosystems PyPI,npm,Maven,Packagist,Go,NuGet --build-bundle dist_bundles\tirscr_offline_bundle.zip --signing-key "REPLACE_WITH_32_CHAR_SIGNING_KEY!"

Download only CISA KEV + EPSS (skip large OSV zips for a quick refresh):

    .\.venv\Scripts\python.exe scripts\fetch_online_intel.py --skip-osv

Build a signed offline bundle from existing local `rules/staarken` and `db_cache`:

    .\.venv\Scripts\python.exe scripts\offline_bundle_build.py --output dist_bundles\tirscr_offline_bundle.zip --signing-key "REPLACE_WITH_32_CHAR_SIGNING_KEY!"

On the **air-gapped TIRscr host**, verify the HMAC-SHA256 signature and per-file SHA-256 digests before importing:

    .\.venv\Scripts\python.exe scripts\offline_bundle_import.py --bundle dist_bundles\tirscr_offline_bundle.zip --signing-key "REPLACE_WITH_32_CHAR_SIGNING_KEY!"

### 5. Healthcheck, Testing, Rule Governance & Benchmarks

Check engine availability, Staarken rule count, and 14-day DB freshness (`--strict-freshness` exits `2` if DB is stale):

    .\.venv\Scripts\python.exe scripts\healthcheck.py
    .\.venv\Scripts\python.exe scripts\healthcheck.py --json --strict-freshness

Validate all Staarken YAML rules and `ruleid:` / `ok:` test fixtures:

    .\.venv\Scripts\python.exe scripts\rule_test_runner.py

Run the Phase 1 vulnerable-vs-secure detection benchmark (generates `docs\BENCHMARK_REPORT.md`):

    .\.venv\Scripts\python.exe scripts\run_benchmark.py

Run the AT-17 large-codebase performance benchmark (generates `docs\PERFORMANCE_REPORT.md`):

    .\.venv\Scripts\python.exe scripts\perf_benchmark.py --files 200 --lines-per-file 100 --write-doc

Run the full automated acceptance test suite (AT-01 through AT-18):

    .\.venv\Scripts\python.exe -m pytest -v

### 6. Encrypted Backup & Verified Restore (AES-256-CBC + HMAC-SHA256)

Create an encrypted backup of the SQLite database, evidence attachments, reports, and Staarken rules:

    powershell -ExecutionPolicy Bypass -File scripts\backup_restore.ps1 -Action backup -Passphrase "StrongBackupPassphrase!2026" -BackupFile backups\tirscr_backup.enc

Verify HMAC authenticity and restore into a target folder:

    powershell -ExecutionPolicy Bypass -File scripts\backup_restore.ps1 -Action restore -Passphrase "StrongBackupPassphrase!2026" -BackupFile backups\tirscr_backup.enc -RestoreDir restored_verify

### 7. Hardened Docker Stack (PostgreSQL + Redis + Celery Worker + All Scanners + PDF)

Build and launch the full containerized stack (worker runs non-root on an `internal: true` no-egress network with Opengrep v2.1.0, Gitleaks, OSV-Scanner v2.5.1, Checkov, and WeasyPrint PDF):

    docker compose up --build -d

Run the end-to-end Docker smoke test (verifies API health, scanner binary versions, WeasyPrint, and blocked worker internet egress):

    powershell -ExecutionPolicy Bypass -File scripts\smoke_test_docker.ps1

View logs or stop containers:

    docker compose logs -f api worker
    docker compose down

---

## Project Structure
- `backend/` - FastAPI routes, RBAC/auth, SQLAlchemy models, Alembic migrations, SAST/SCA/Mobile/CI-CD/AI/SBOM/VEX engines, Celery workers
- `frontend/` - React + Vite consultant dashboard (9 views)
- `rules/staarken/` - Staarken-owned Opengrep/Semgrep YAML rulepacks (27+ rules)
- `rules/tests/` - Annotated `ruleid:` / `ok:` rule verification fixtures
- `scripts/` - Standalone CLI, offline intel fetcher/bundler/importer, rule harness, benchmarks, healthcheck, encrypted backup/restore, Docker smoke test
- `docker/` - Hardened non-root scanner worker Dockerfile
- `docs/` - SRS/Architecture, Language Coverage Matrix, Deployment & User Manual, Security Testing Report, Benchmark & Performance Reports
- `tests/` - Full automated pytest suite covering AT-01 through AT-18