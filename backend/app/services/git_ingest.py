from __future__ import annotations

import base64
import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,120}$")


class GitIngestionError(ValueError):
    """Raised when a Git URL violates security boundaries or cloning fails."""


def validate_git_url(repo_url: str) -> str:
    """
    Strictly allow HTTPS Git repository URLs and block SSRF (loopback/private/link-local IPs),
    file:// schemes, embedded credentials, and leading-dash Git argument injection.
    """
    cleaned = (repo_url or "").strip()
    if not cleaned or cleaned.startswith("-"):
        raise GitIngestionError("Invalid Git repository URL.")

    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise GitIngestionError("Only HTTPS Git repository URLs are permitted (file://, ssh://, http:// blocked).")
    if parsed.username or parsed.password:
        raise GitIngestionError("Do not embed credentials directly in the repository URL; pass auth_token separately.")

    host = (parsed.hostname or "").lower()
    if not host or host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise GitIngestionError(f"Blocked internal/loopback Git host '{host}'.")

    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None and (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
    ):
        raise GitIngestionError(f"Blocked non-public IP address '{host}' in Git URL.")

    return cleaned


def clone_git_repository(
    *,
    repo_url: str,
    dest_dir: Path,
    branch: Optional[str] = None,
    auth_token: Optional[str] = None,
    full_history: bool = False,
    timeout_seconds: int = 120,
) -> Path:
    if not shutil.which("git"):
        raise GitIngestionError("git binary is not installed on this host.")

    safe_url = validate_git_url(repo_url)
    if branch and (branch.startswith("-") or not SAFE_BRANCH_RE.match(branch)):
        raise GitIngestionError(f"Invalid Git branch name: '{branch}'.")

    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git"]
    if auth_token:
        basic = base64.b64encode(f"x-access-token:{auth_token}".encode("utf-8")).decode("ascii")
        cmd.extend(["-c", f"http.extraHeader=AUTHORIZATION: Basic {basic}"])

    cmd.append("clone")
    if not full_history:
        cmd.extend(["--depth", "1"])
    if branch:
        cmd.extend(["--branch", branch, "--single-branch"])
    cmd.extend(["--", safe_url, str(dest_dir)])

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"

    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise GitIngestionError(f"Git clone timed out after {timeout_seconds}s.")

    if proc.returncode != 0:
        shutil.rmtree(dest_dir, ignore_errors=True)
        err_msg = (proc.stderr or "Git clone failed.").replace(auth_token or "___NONE___", "***")
        raise GitIngestionError(err_msg.strip()[:300])

    return dest_dir