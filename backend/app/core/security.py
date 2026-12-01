from __future__ import annotations

import zipfile
from pathlib import Path


class ArchiveSecurityError(ValueError):
    """Raised when an uploaded archive violates path traversal or size safety limits."""


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_files: int = 20000,
    max_uncompressed_bytes: int = 500 * 1024 * 1024,
) -> Path:
    """Safely extract a ZIP archive while defending against ZipSlip and ZipBombs."""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise ArchiveSecurityError(f"Archive exceeds maximum file limit ({max_files}).")

        total_size = 0
        for info in infos:
            total_size += info.file_size
            if total_size > max_uncompressed_bytes:
                raise ArchiveSecurityError("Archive exceeds maximum uncompressed size limit.")

            # Reject symlinks inside zip archives (Unix external_attr check)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ArchiveSecurityError(f"Symlink entry blocked: {info.filename}")

            target_path = (dest_resolved / info.filename).resolve()
            if not str(target_path).startswith(str(dest_resolved)):
                raise ArchiveSecurityError(f"Path traversal attempt detected: {info.filename}")

        zf.extractall(dest_resolved)

    return dest_resolved


def mask_secret(secret_value: str, visible_prefix: int = 4, visible_suffix: int = 2) -> str:
    """Mask sensitive tokens/passwords before storing or rendering in UI/reports."""
    if not secret_value:
        return ""
    length = len(secret_value)
    if length <= visible_prefix + visible_suffix:
        return "*" * length
    return f"{secret_value[:visible_prefix]}{'*' * (length - visible_prefix - visible_suffix)}{secret_value[-visible_suffix:]}"
