from __future__ import annotations

import csv
import gzip
import io
import json
from pathlib import Path
from typing import Any, Dict, Optional


class ThreatIntelIndex:
    """Offline CISA KEV & FIRST EPSS lookup index for risk-based SCA prioritization."""

    def __init__(self, intel_dir: Path) -> None:
        self.intel_dir = intel_dir
        self._kev: Dict[str, Dict[str, Any]] = {}
        self._epss: Dict[str, Dict[str, float]] = {}
        self._load()

    def _load(self) -> None:
        kev_file = self.intel_dir / "kev.json"
        if kev_file.exists():
            try:
                data = json.loads(kev_file.read_text(encoding="utf-8", errors="ignore"))
                for item in data.get("vulnerabilities", []):
                    cve = str(item.get("cveID", "")).upper().strip()
                    if cve:
                        self._kev[cve] = {
                            "date_added": item.get("dateAdded"),
                            "due_date": item.get("dueDate"),
                            "ransomware_use": item.get("knownRansomwareCampaignUse"),
                            "short_description": item.get("shortDescription"),
                        }
            except (OSError, json.JSONDecodeError):
                pass

        epss_gz = self.intel_dir / "epss.csv.gz"
        epss_csv = self.intel_dir / "epss.csv"
        raw_text: Optional[str] = None
        try:
            if epss_gz.exists():
                with gzip.open(epss_gz, "rt", encoding="utf-8", errors="ignore") as fh:
                    raw_text = fh.read()
            elif epss_csv.exists():
                raw_text = epss_csv.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            raw_text = None

        if raw_text:
            lines = [ln for ln in raw_text.splitlines() if ln and not ln.startswith("#")]
            reader = csv.DictReader(io.StringIO("\n".join(lines)))
            for row in reader:
                cve = str(row.get("cve", "")).upper().strip()
                if not cve:
                    continue
                try:
                    self._epss[cve] = {
                        "epss": float(row["epss"]),
                        "percentile": float(row["percentile"]),
                    }
                except (KeyError, ValueError, TypeError):
                    continue

    def enrich_cve(self, cve_id: str) -> Dict[str, Any]:
        key = (cve_id or "").upper().strip()
        kev_info = self._kev.get(key)
        epss_info = self._epss.get(key)
        in_kev = kev_info is not None
        epss_score = epss_info["epss"] if epss_info else None
        epss_pct = epss_info["percentile"] if epss_info else None

        if in_kev:
            priority = "CRITICAL_ACTIVE_EXPLOIT"
        elif epss_score is not None and epss_score >= 0.50:
            priority = "HIGH_EXPLOIT_PROBABILITY"
        elif epss_score is not None and epss_score >= 0.15:
            priority = "ELEVATED_EXPLOIT_PROBABILITY"
        else:
            priority = "STANDARD"

        return {
            "cve": key,
            "in_kev": in_kev,
            "kev_due_date": kev_info.get("due_date") if kev_info else None,
            "kev_ransomware": kev_info.get("ransomware_use") if kev_info else None,
            "epss_score": epss_score,
            "epss_percentile": epss_pct,
            "risk_priority": priority,
        }