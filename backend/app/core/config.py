from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    app_name: str = os.getenv("APP_NAME", "TIRscr")
    org_name: str = os.getenv("ORG_NAME", "Staarken InfoSec")
    offline_mode: bool = os.getenv("OFFLINE_MODE", "true").lower() == "true"
    allow_external_network: bool = os.getenv("ALLOW_EXTERNAL_NETWORK", "false").lower() == "true"
    secret_key: str = os.getenv("SECRET_KEY", "dev-only-tirscr-hmac-sha256-key-change-in-prod!!")
    source_retention_days: int = int(os.getenv("SOURCE_RETENTION_DAYS", "30"))
    db_stale_threshold_days: int = int(os.getenv("DB_STALE_THRESHOLD_DAYS", "14"))
    max_upload_bytes: int = int(os.getenv("MAX_UPLOAD_MB", "250")) * 1024 * 1024
    max_evidence_bytes: int = int(os.getenv("MAX_EVIDENCE_MB", "15")) * 1024 * 1024
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./tirscr_local.db")
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    workspace_dir: Path = Path(os.getenv("WORKSPACE_DIR", "storage/workspaces"))
    report_dir: Path = Path(os.getenv("REPORT_DIR", "storage/reports"))
    evidence_dir: Path = Path(os.getenv("EVIDENCE_DIR", "storage/evidence"))
    rules_dir: Path = Path(os.getenv("RULES_DIR", "rules/staarken"))
    db_cache_dir: Path = Path(os.getenv("DB_CACHE_DIR", "db_cache"))

    # Optional Local-Only Ollama Triage (OFF by default, strictly loopback-only)
    enable_local_llm_triage: bool = os.getenv("ENABLE_LOCAL_LLM_TRIAGE", "false").lower() == "true"
    ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")

    def load_db_metadata(self) -> dict:
        meta_file = self.db_cache_dir / "metadata.json"
        if not meta_file.exists():
            meta = {
                "osv_db_version": "missing",
                "osv_db_updated_at": "unknown",
                "semgrep_rules_version": "missing",
            }
        else:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))

        age_days: int | None = None
        is_stale = True
        stale_reason = "Vulnerability database has not been initialized."
        updated_str = str(meta.get("osv_db_updated_at", "")).strip()

        if updated_str and updated_str.lower() != "unknown":
            try:
                parsed = datetime.fromisoformat(updated_str.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                delta = datetime.now(timezone.utc) - parsed
                age_days = max(0, int(delta.total_seconds() // 86400))
                if age_days > self.db_stale_threshold_days:
                    is_stale = True
                    stale_reason = (
                        f"Offline vulnerability DB is {age_days} day(s) old "
                        f"(exceeds {self.db_stale_threshold_days}-day freshness threshold)."
                    )
                else:
                    is_stale = False
                    stale_reason = ""
            except ValueError:
                is_stale = True
                stale_reason = f"Unparseable DB timestamp '{updated_str}'."

        meta["osv_db_age_days"] = age_days
        meta["stale_threshold_days"] = self.db_stale_threshold_days
        meta["is_stale"] = is_stale
        meta["stale_warning"] = stale_reason
        return meta


settings = Settings()