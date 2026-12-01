# TIRscr Architecture, Technology Rationale & Detection Limitations

## 1. Modular Architecture

    [React + Vite UI] ---> [FastAPI REST API + SecurityHeadersMiddleware + RBAC]
                                 |
                 +---------------+---------------+
                 |                               |
        [PostgreSQL / SQLite]             [Redis Broker]
        (Clients, Projects,                      |
         Memberships, Findings,           [Celery Worker]
         History, AuditLogs)                     |
                                 +---------------+---------------+
                                 |               |               |
                             [SAST]          [Secrets]      [SCA & IaC]
                      (Semgrep + AST)     (Gitleaks +     (OSV-Scanner +
                                          Masked Regex)   CycloneDX + Checkov)
                                                 |
                                      [Multi-Format Reporter]
                                  (HTML, PDF, JSON, CSV, SARIF)

## 2. Technology Stack & Licensing Rationale

| Component | Technology | Rationale | License |
| :--- | :--- | :--- | :--- |
| Backend API | Python / FastAPI | Async-ready, Pydantic schema validation, OpenAPI docs | MIT |
| Frontend UI | React + Vite | Lightweight SPA with fast builds and zero runtime bloat | MIT |
| Database / ORM | PostgreSQL + SQLAlchemy 2.0 | ACID isolation, JSON columns, SQLite test parity | PostgreSQL / MIT |
| Background Queue | Celery + Redis | Non-blocking scans for large codebases (`AT-17`) | BSD-3 |
| SAST Engine | Semgrep + TIRscr Python AST | Fast multi-language AST & taint rules; offline-capable | LGPL-2.1 / In-house |
| Secrets Engine | Gitleaks + TIRscr Masker | High-precision credential detection + mandatory masking | MIT / In-house |
| SCA / SBOM | OSV-Scanner + CycloneDX 1.5 | Offline local OSV database support; standardized SBOM | Apache-2.0 |
| IaC Review | Checkov | Docker, Kubernetes, Terraform, CI/CD policy checks | Apache-2.0 |
| PDF Reporting | WeasyPrint + Jinja2 | Branded executive & technical PDFs directly from HTML | BSD-3 |

## 3. Detection Methods Implemented & Known Limitations (SOW Section 3.2)
- **Structural AST Analysis (`TIRscr-AST`):** Parses Python syntax trees to distinguish parameterized queries from string-concatenated SQL, eliminating comment/string-literal false positives. *Limitation:* Single-file intra-procedural scope; cross-file taint chains require Semgrep Pro or CodeQL.
- **Contextual SAST Rules (`Semgrep` + `TIRscr-SAST`):** Evaluates semantic patterns across Java, JS/TS, Python, and PHP with CWE/OWASP metadata. *Limitation:* Business logic flaws and complex multi-hop authorization bypasses require consultant manual review using TIRscr's triage & code-context viewer.
- **Offline Vulnerability Intelligence:** SCA CVE lookups in offline mode reflect the timestamp in `db_cache/metadata.json`, which is surfaced in the dashboard banner and all exported reports.