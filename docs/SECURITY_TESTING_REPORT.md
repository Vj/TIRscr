# TIRscr Application Security Verification Report (SOW Section 7 & AT-16)

| Security Control | Implementation | Verification |
| :--- | :--- | :--- |
| Password Storage | PBKDF2-HMAC-SHA256 (600,000 iterations + 16-byte random salt) | Verified in `backend/app/core/auth.py` |
| Authentication & RBAC | Signed JWT (`HS256`, 60-min TTL) + 4-tier roles (`admin`, `lead_analyst`, `analyst`, `viewer`) | Verified in `test_step2_db_rbac_retest.py` |
| Client/Project Segregation (`AT-18`) | Explicit `ProjectMembership` lookup enforced on every project, assessment, finding, job, and report route; denied attempts audit-logged | Verified in `test_at18_strict_project_rbac_segregation` |
| Malicious Archive Defense (`AT-16`) | `safe_extract_zip()` blocks ZipSlip (`../`), Unix symlinks, file-count exhaustion, and uncompressed ZipBombs | Verified in `test_at01_at16_safe_zip_and_zipslip_protection` & `test_at16_malicious_zip_blocked_and_audited` |
| Secret Masking | All detected secrets masked before database persistence, UI display, and report export | Verified in `test_at05_secret_detection_and_masking` & `test_at05_gitleaks_parser_masks_secret` |
| No Auto-Execution | TIRscr performs strictly static inspection; uploaded code is never imported or executed | Architectural guarantee |
| HTTP Security Headers | `SecurityHeadersMiddleware` sets `X-Content-Type-Options`, `X-Frame-Options`, `CSP`, `Referrer-Policy`, `Cache-Control: no-store` | Verified in `test_step5_hardening_benchmark.py` |
| Secure Deletion & Retention | `secure_delete_directory()` zero-overwrites files + fsync before unlink, confined strictly inside `WORKSPACE_DIR` | Verified in `test_step5_hardening_benchmark.py` |
| Container Isolation | Non-root `tirscr` UID `10001` in `docker/Dockerfile.worker`; rules & DB caches mounted read-only (`:ro`) | Verified in `docker/Dockerfile.worker` & `docker-compose.yml` |