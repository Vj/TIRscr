from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_manifest(manifest_bytes: bytes, signing_key: str) -> str:
    return hmac.new(signing_key.encode("utf-8"), manifest_bytes, hashlib.sha256).hexdigest()


def build_offline_bundle(
    *,
    source_root: Path,
    output_zip: Path,
    signing_key: str,
    rules_version: str = "staarken-1.2.0",
) -> Path:
    """Package rules/staarken and db_cache into a SHA-256 + HMAC-signed offline transfer bundle."""
    if not signing_key or len(signing_key) < 16:
        raise ValueError("Signing key must be at least 16 characters.")

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    bundle_id = f"tirscr-bundle-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"

    files_to_pack: Dict[str, bytes] = {}
    for folder_name in ("rules/staarken", "db_cache"):
        base = source_root / folder_name
        if not base.exists():
            continue
        for item in sorted(base.rglob("*")):
            if not item.is_file():
                continue
            rel = str(item.relative_to(source_root)).replace("\\", "/")
            if rel == "db_cache/metadata.json":
                continue
            files_to_pack[f"payload/{rel}"] = item.read_bytes()

    file_hashes = {arc_name: sha256_bytes(data) for arc_name, data in sorted(files_to_pack.items())}

    manifest = {
        "schema_version": "1.0",
        "bundle_id": bundle_id,
        "created_at": timestamp,
        "osv_db_version": f"osv-signed-{timestamp[:10]}",
        "osv_db_updated_at": timestamp,
        "semgrep_rules_version": rules_version,
        "semgrep_rules_updated_at": timestamp,
        "gitleaks_rules_version": rules_version,
        "file_count": len(file_hashes),
        "files": file_hashes,
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    signature = sign_manifest(manifest_bytes, signing_key)

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("manifest.sig", signature)
        for arc_name, data in sorted(files_to_pack.items()):
            zf.writestr(arc_name, data)

    return output_zip


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a signed TIRscr offline intelligence bundle.")
    parser.add_argument("--source-root", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--output", default="dist_bundles/tirscr_offline_bundle.zip")
    parser.add_argument("--signing-key", default=os.getenv("TIRSCR_BUNDLE_KEY", ""))
    parser.add_argument("--rules-version", default="staarken-1.2.0")
    args = parser.parse_args()

    out = build_offline_bundle(
        source_root=Path(args.source_root),
        output_zip=Path(args.output),
        signing_key=args.signing_key,
        rules_version=args.rules_version,
    )
    print(f"Signed offline bundle created: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())