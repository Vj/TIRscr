from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    app_name: str = os.getenv("APP_NAME", "TIRscr")
    org_name: str = os.getenv("ORG_NAME", "Staarken InfoSec")
    offline_mode: bool = os.getenv("OFFLINE_MODE", "true").lower() == "true"
    allow_external_network: bool = os.getenv("ALLOW_EXTERNAL_NETWORK", "false").lower() == "true"
    secret_key: str = os.getenv("SECRET_KEY", "dev-only-change-in-prod")
    source_retention_days: int = int(os.getenv("SOURCE_RETENTION_DAYS", "30"))
    max_upload_bytes: int = int(os.getenv("MAX_UPLOAD_MB", "250")) * 1024 * 1024
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./tirscr_local.db")
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    workspace_dir: Path = Path(os.getenv("WORKSPACE_DIR", "storage/workspaces"))
    report_dir: Path = Path(os.getenv("REPORT_DIR", "storage/reports"))
    rules_dir: Path = Path(os.getenv("RULES_DIR", "rules/staarken"))
    db_cache_dir: Path = Path(os.getenv("DB_CACHE_DIR", "db_cache"))

    def load_db_metadata(self) -> dict:
        meta_file = self.db_cache_dir / "metadata.json"
        if not meta_file.exists():
            return {
                "osv_db_version": "missing",
                "osv_db_updated_at": "unknown",
                "semgrep_rules_version": "missing",
            }
        return json.loads(meta_file.read_text(encoding="utf-8"))


settings = Settings()
