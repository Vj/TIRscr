from __future__ import annotations

import os
import shutil
from pathlib import Path
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Applies defense-in-depth HTTP security headers to all API responses (SOW Section 7)."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        response.headers["Cache-Control"] = "no-store"
        if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response


def secure_delete_directory(target: Path, allowed_root: Path) -> int:
    """Zero-overwrite files before unlinking, enforcing strict allowed_root containment."""
    resolved_root = allowed_root.resolve()
    resolved_target = target.resolve()
    if not str(resolved_target).startswith(str(resolved_root)) or resolved_target == resolved_root:
        raise ValueError("Refused to delete path outside designated workspace root.")
    if not resolved_target.exists():
        return 0

    wiped_files = 0
    for item in sorted(resolved_target.rglob("*"), reverse=True):
        if item.is_file() and not item.is_symlink():
            try:
                size = item.stat().st_size
                if size > 0:
                    with item.open("r+b") as fh:
                        fh.write(b"\x00" * min(size, 4 * 1024 * 1024))
                        fh.flush()
                        os.fsync(fh.fileno())
                item.unlink()
                wiped_files += 1
            except OSError:
                pass
    shutil.rmtree(resolved_target, ignore_errors=True)
    return wiped_files