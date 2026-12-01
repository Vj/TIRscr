from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path


class BundleVerificationError(ValueError):
    """Raised when signature, file hash, or archive path validation fails."""


def import_offline_bundle(*, bundle_zip: Path, target_root: Path, signing_key: str) -> dict:
    """Verify HMAC signature and per-file SHA-256 digests BEFORE importing into an air-gapped TIRscr host."""
    if not bundle_zip.exists():
        raise BundleVerificationError(f"Bundle not found: {bundle_zip}")
    if not signing_key:
        raise BundleVerificationError("Signing key is required to verify offline bundle authenticity.")

    resolved_root = target_root.resolve()

    with zipfile.ZipFile(bundle_zip, "r") as zf:
        names = set(zf.namelist())
        if "manifest.json" not in names or "manifest.sig" not in names:
            raise BundleVerificationError("Invalid bundle: missing manifest.json or manifest.sig.")

        manifest_bytes = zf.read("manifest.json")
        provided_sig = zf.read("manifest.sig").decode("utf-8").strip()
        expected_sig = hmac.new(signing_key.encode("utf-8"), manifest_bytes, hashlib.sha256).hexdigest()

        if not hmac.compare_digest(provided_sig, expected_sig):
            raise BundleVerificationError("Signature verification failed: bundle may be tampered or wrong key.")

        manifest = json.loads(manifest_bytes.decode("utf-8"))
        expected_files: dict[str, str] = manifest.get("files", {})

        # Pre-validate every file hash and target path before writing anything to disk
        staged_writes: list[tuple[Path, bytes]] = []
        for arc_name, expected_sha in expected_files.items():
            if not arc_name.startswith("payload/"):
                raise BundleVerificationError(f"Unexpected payload prefix: {arc_name}")
            rel_target = arc_name[len("payload/"):]
            if not (rel_target.startswith("rules/staarken/") or rel_target.startswith("db_cache/")):
                raise BundleVerificationError(f"Disallowed target path in bundle: {rel_target}")
            dest_path = (resolved_root / rel_target).resolve()
            if not str(dest_path).startswith(str(resolved_root)):
                raise BundleVerificationError(f"Path traversal blocked in bundle: {arc_name}")

            if arc_name not in names:
                raise BundleVerificationError(f"Manifest entry missing from archive: {arc_name}")

            blob = zf.read(arc_name)
            actual_sha = hashlib.sha256(blob).hexdigest()
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise BundleVerificationError(f"Integrity check failed for {arc_name}: SHA-256 mismatch.")
            staged_writes.append((dest_path, blob))

        # All checks passed: commit verified files to disk
        for dest_path, blob in staged_writes:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_bytes(blob)

        meta_out = {
            "schema_version": manifest.get("schema_version", "1.0"),
            "bundle_id": manifest.get("bundle_id"),
            "bundle_verified": True,
            "imported_at": datetime.now(timezone.utc).isoformat(),
            "osv_db_version": manifest.get("osv_db_version"),
            "osv_db_updated_at": manifest.get("osv_db_updated_at"),
            "semgrep_rules_version": manifest.get("semgrep_rules_version"),
            "semgrep_rules_updated_at": manifest.get("semgrep_rules_updated_at"),
            "gitleaks_rules_version": manifest.get("gitleaks_rules_version"),
            "notes": f"Verified & imported from signed bundle {manifest.get('bundle_id')}",
        }
        meta_file = resolved_root / "db_cache" / "metadata.json"
        meta_file.parent.mkdir(parents=True, exist_ok=True)
        meta_file.write_text(json.dumps(meta_out, indent=2), encoding="utf-8")
        return meta_out


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify and import a signed TIRscr offline bundle.")
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--target-root", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--signing-key", default=os.getenv("TIRSCR_BUNDLE_KEY", ""))
    args = parser.parse_args()

    meta = import_offline_bundle(
        bundle_zip=Path(args.bundle),
        target_root=Path(args.target_root),
        signing_key=args.signing_key,
    )
    print(f"Verified & imported bundle {meta['bundle_id']} (DB updated: {meta['osv_db_updated_at']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())