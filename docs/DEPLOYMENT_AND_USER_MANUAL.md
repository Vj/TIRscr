# TIRscr Deployment & User Manual

## 1. Administrator Installation
### Option A: Production Docker Stack (Recommended)
1. Copy `.env.example` to `.env` and set a strong 64-character `SECRET_KEY`.
2. Build and launch services:

    docker compose up --build -d

3. Confirm API health at `[http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)`.

### Option B: Native Windows Local Development
1. Backend: `.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload`
2. Frontend: `cd frontend; npm install; npm run dev`
3. Open `[http://127.0.0.1:5173](http://127.0.0.1:5173)`.

## 2. Offline / Online Database Management
- **Offline Operation:** Keep `OFFLINE_MODE=true` and `ALLOW_EXTERNAL_NETWORK=false` in `.env`. All engines execute without internet access and display the cache version from `db_cache/metadata.json`.
- **Refreshing Vulnerability Feeds (Online Staging Host):** Run `.\scripts\update_offline_db.ps1` (or `scripts/update_offline_db.sh`), sync updated OSV/Semgrep bundles into `db_cache/` and `rules/`, and transfer offline to the air-gapped TIRscr host.

## 3. Consultant Assessment Workflow
1. **Sign In:** On first run, click **First-Time Setup** to bootstrap the initial Administrator account.
2. **Client & Project Setup:** Create the Client, create the Project with appropriate source retention days, and assign team members under **Settings & Audit**.
3. **Run Assessment:** Navigate to **New Assessment**, choose Offline/Online and Technical/Executive mode, and either upload a `.zip` archive or queue an async local directory scan.
4. **Validate Findings:** Open **Findings & Triage** (or **Secrets Dashboard**), inspect surrounding source context, mark findings as **Confirmed** or **False Positive**, and add manual validation notes.
5. **Retesting & Delivery:** Upload the remediated build, run **Compare Assessments** under **Reports & Retesting** to verify Fixed vs. Outstanding findings, and download branded HTML/PDF/JSON/CSV/SARIF/SBOM deliverables.
6. **Secure Source Purge:** After engagement sign-off, call `DELETE /api/v1/projects/{project_id}/workspaces` or `POST /api/v1/admin/retention/enforce` to zero-overwrite and remove extracted client source code.