from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List

import httpx

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from offline_bundle_build import build_offline_bundle

DEFAULT_ECOSYSTEMS = ["PyPI", "npm", "Maven", "Packagist", "Go", "NuGet"]
OSV_BUCKET_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
CISA_KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/refs/heads/develop/known_exploited_vulnerabilities.json",
]
FIRST_EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def _download_file(client: httpx.Client, url: str, dest: Path) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with client.stream("GET", url, follow_redirects=True) as resp:
        resp.raise_for_status()
        total = 0
        with dest.open("wb") as fh:
            for chunk in resp.iter_bytes(chunk_size=1024 * 256):
                fh.write(chunk)
                total += len(chunk)
    return total


def fetch_all_intel(
    *,
    db_cache_dir: Path,
    ecosystems: List[str],
    skip_osv: bool = False,
    timeout_seconds: float = 120.0,
) -> dict:
    """
    Run ONLY on an internet-connected staging host to populate db_cache/ with real
    OSV ecosystem archives, CISA KEV JSON, and FIRST EPSS daily scores.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    osv_root = db_cache_dir / "osv" / "osv-scanner"
    intel_root = db_cache_dir / "intel"
    intel_root.mkdir(parents=True, exist_ok=True)

    downloaded_ecosystems: List[str] = []
    kev_count = 0
    epss_rows = 0

    with httpx.Client(timeout=timeout_seconds, headers={"User-Agent": "TIRscr-Intel-Staging/1.4"}) as client:
        if not skip_osv:
            for eco in ecosystems:
                url = f"{OSV_BUCKET_BASE}/{eco}/all.zip"
                out_zip = osv_root / eco / "all.zip"
                print(f"==> Downloading OSV ecosystem '{eco}' from {url} ...")
                size = _download_file(client, url, out_zip)
                print(f"    Saved {out_zip} ({size / (1024 * 1024):.1f} MB)")
                downloaded_ecosystems.append(eco)

        # CISA KEV with official GitHub mirror fallback
        kev_dest = intel_root / "kev.json"
        kev_ok = False
        for kev_url in CISA_KEV_URLS:
            try:
                print(f"==> Downloading CISA KEV catalog from {kev_url} ...")
                _download_file(client, kev_url, kev_dest)
                kev_data = json.loads(kev_dest.read_text(encoding="utf-8"))
                kev_count = len(kev_data.get("vulnerabilities", []))
                print(f"    Loaded {kev_count} KEV entries.")
                kev_ok = True
                break
            except Exception as exc:
                print(f"    Mirror fallback triggered ({exc})")
        if not kev_ok:
            raise RuntimeError("Failed to download CISA KEV from all configured sources.")

        # FIRST EPSS daily compressed CSV
        epss_dest = intel_root / "epss.csv.gz"
        print(f"==> Downloading FIRST EPSS daily scores from {FIRST_EPSS_URL} ...")
        _download_file(client, FIRST_EPSS_URL, epss_dest)
        with gzip.open(epss_dest, "rt", encoding="utf-8", errors="ignore") as fh:
            epss_rows = sum(1 for ln in fh if ln and not ln.startswith(("#", "cve,")))
        print(f"    Loaded {epss_rows} EPSS CVE scores.")

    meta = {
        "schema_version": "1.1",
        "osv_db_version": f"osv-live-{timestamp[:10]}",
        "osv_db_updated_at": timestamp,
        "osv_ecosystems": downloaded_ecosystems,
        "kev_count": kev_count,
        "epss_count": epss_rows,
        "semgrep_rules_version": "staarken-1.4.0",
        "semgrep_rules_updated_at": timestamp,
        "gitleaks_rules_version": "staarken-1.4.0",
        "notes": "Populated via scripts/fetch_online_intel.py on online staging host.",
    }
    meta_file = db_cache_dir / "metadata.json"
    meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch OSV, CISA KEV & FIRST EPSS feeds on an online staging host.")
    parser.add_argument("--db-cache", default=str(ROOT / "db_cache"))
    parser.add_argument("--ecosystems", default=",".join(DEFAULT_ECOSYSTEMS))
    parser.add_argument("--skip-osv", action="store_true", help="Fetch only KEV and EPSS (skip large OSV zips).")
    parser.add_argument("--build-bundle", default="", help="Optional output ZIP path to immediately sign an offline bundle.")
    parser.add_argument("--signing-key", default=os.getenv("TIRSCR_BUNDLE_KEY", ""))
    args = parser.parse_args()

    ecos = [e.strip() for e in args.ecosystems.split(",") if e.strip()]
    meta = fetch_all_intel(db_cache_dir=Path(args.db_cache), ecosystems=ecos, skip_osv=args.skip_osv)
    print(f"==> Intel cache updated: {meta['osv_db_version']} (KEV={meta['kev_count']}, EPSS={meta['epss_count']})")

    if args.build_bundle:
        out = build_offline_bundle(
            source_root=ROOT,
            output_zip=Path(args.build_bundle),
            signing_key=args.signing_key,
            rules_version=meta["semgrep_rules_version"],
        )
        print(f"==> Signed offline bundle ready for air-gapped transfer: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())