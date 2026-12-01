from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS

PATH_PARAM_RE = re.compile(r"(?:\{([A-Za-z0-9_]+)\}|<(?:\w+:)?([A-Za-z0-9_]+)>|:([A-Za-z0-9_]+))")
AUTH_HINT_RE = re.compile(
    r"(?:login_required|jwt_required|permission_required|Depends\s*\([^)]*(?:user|auth|role|token|perm)|"
    r"@PreAuthorize|@Secured|@RolesAllowed|authenticate|requireAuth|isAuthenticated|middleware\s*\([^)]*auth)",
    re.IGNORECASE,
)

PY_FASTAPI_RE = re.compile(r"@\w+\.(get|post|put|delete|patch|options|head)\s*\(\s*['\"]([^'\"]+)['\"]")
PY_FLASK_RE = re.compile(r"@\w+\.route\s*\(\s*['\"]([^'\"]+)['\"]([^)]*)\)")
PY_DJANGO_RE = re.compile(r"\b(?:re_)?path\s*\(\s*['\"]([^'\"]+)['\"]")
JS_EXPRESS_RE = re.compile(r"\b(?:app|router)\.(get|post|put|delete|patch|all)\s*\(\s*['\"]([^'\"]+)['\"](.*)")
JAVA_SPRING_RE = re.compile(
    r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*\(([^)]*)\)"
)
PHP_LARAVEL_RE = re.compile(r"Route::(get|post|put|delete|patch|any)\s*\(\s*['\"]([^'\"]+)['\"](.*)")


def _extract_params(route_path: str) -> List[str]:
    params: List[str] = []
    for m in PATH_PARAM_RE.finditer(route_path):
        name = m.group(1) or m.group(2) or m.group(3)
        if name and name not in params:
            params.append(name)
    return params


def _detect_decorator_auth(lines: List[str], line_idx: int) -> str | None:
    """
    For decorator/annotation-based routes (FastAPI, Flask, Spring Boot):
    - Scan upward ONLY across contiguous decorator/annotation lines starting with '@'.
    - Scan downward across contiguous decorators and the function/method signature.
    Never crosses into a previous or subsequent route handler.
    """
    relevant: List[str] = []

    # Upward contiguous annotations/decorators only
    i = line_idx - 1
    while i >= 0 and lines[i].strip().startswith("@"):
        relevant.append(lines[i])
        i -= 1

    relevant.append(lines[line_idx])

    # Downward: decorators + handler signature (stops before body or next decorator after signature)
    j = line_idx + 1
    saw_signature = False
    while j < len(lines) and j <= line_idx + 6:
        stripped = lines[j].strip()
        if not stripped:
            break
        if saw_signature and (stripped.startswith("@") or stripped.startswith(("def ", "async def "))):
            break
        relevant.append(lines[j])
        if stripped.startswith(("def ", "async def ", "public ", "protected ", "private ")):
            saw_signature = True
        if saw_signature and (stripped.endswith(":") or "{" in stripped):
            break
        j += 1

    m = AUTH_HINT_RE.search("\n".join(relevant))
    return m.group(0).strip() if m else None


def _detect_inline_route_auth(lines: List[str], line_idx: int) -> str | None:
    """
    For inline router registrations (Express, Laravel, Django):
    Inspect the current route statement only (extending across lines only if parentheses remain open).
    """
    chunk = [lines[line_idx]]
    open_parens = lines[line_idx].count("(") - lines[line_idx].count(")")
    j = line_idx + 1
    while open_parens > 0 and j < len(lines) and j <= line_idx + 4:
        chunk.append(lines[j])
        open_parens += lines[j].count("(") - lines[j].count(")")
        j += 1

    m = AUTH_HINT_RE.search("\n".join(chunk))
    return m.group(0).strip() if m else None


def extract_attack_surface(root_dir: Path) -> Dict[str, Any]:
    """Extract web/API entry points, HTTP methods, parameters, and auth hints for pentest handoff."""
    endpoints: List[Dict[str, Any]] = []

    for path in sorted(root_dir.rglob("*")):
        if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts) or not path.is_file():
            continue
        ext = path.suffix.lower()
        if ext not in {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php"}:
            continue

        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue

        rel = str(path.relative_to(root_dir)).replace("\\", "/")

        for idx, line in enumerate(lines):
            ln = idx + 1
            if ext == ".py":
                m = PY_FASTAPI_RE.search(line)
                if m:
                    method, route = m.group(1).upper(), m.group(2)
                    auth = _detect_decorator_auth(lines, idx)
                    endpoints.append({
                        "framework": "FastAPI",
                        "method": method,
                        "path": route,
                        "params": _extract_params(route),
                        "auth_detected": bool(auth),
                        "auth_hint": auth,
                        "file": rel,
                        "line": ln,
                    })
                    continue

                m = PY_FLASK_RE.search(line)
                if m:
                    route, rest = m.group(1), m.group(2)
                    methods_m = re.search(r"methods\s*=\s*\[([^\]]+)\]", rest)
                    method = methods_m.group(1).replace("'", "").replace('"', "").strip() if methods_m else "GET"
                    auth = _detect_decorator_auth(lines, idx)
                    endpoints.append({
                        "framework": "Flask",
                        "method": method,
                        "path": route,
                        "params": _extract_params(route),
                        "auth_detected": bool(auth),
                        "auth_hint": auth,
                        "file": rel,
                        "line": ln,
                    })
                    continue

                m = PY_DJANGO_RE.search(line)
                if m and ("urls" in path.name.lower() or "urlpatterns" in "\n".join(lines[:40])):
                    route = m.group(1)
                    auth = _detect_inline_route_auth(lines, idx)
                    endpoints.append({
                        "framework": "Django",
                        "method": "ANY",
                        "path": f"/{route.lstrip('/')}",
                        "params": _extract_params(route),
                        "auth_detected": bool(auth),
                        "auth_hint": auth,
                        "file": rel,
                        "line": ln,
                    })

            elif ext in {".js", ".ts", ".jsx", ".tsx"}:
                m = JS_EXPRESS_RE.search(line)
                if m:
                    method, route = m.group(1).upper(), m.group(2)
                    auth = _detect_inline_route_auth(lines, idx)
                    endpoints.append({
                        "framework": "Express",
                        "method": method,
                        "path": route,
                        "params": _extract_params(route),
                        "auth_detected": bool(auth),
                        "auth_hint": auth,
                        "file": rel,
                        "line": ln,
                    })

            elif ext == ".java":
                m = JAVA_SPRING_RE.search(line)
                if m:
                    ann, args = m.group(1), m.group(2)
                    method_map = {
                        "GetMapping": "GET",
                        "PostMapping": "POST",
                        "PutMapping": "PUT",
                        "DeleteMapping": "DELETE",
                        "PatchMapping": "PATCH",
                        "RequestMapping": "ANY",
                    }
                    path_m = re.search(r'"([^"]+)"', args)
                    route = path_m.group(1) if path_m else "/"
                    auth = _detect_decorator_auth(lines, idx)
                    endpoints.append({
                        "framework": "Spring Boot",
                        "method": method_map[ann],
                        "path": route,
                        "params": _extract_params(route),
                        "auth_detected": bool(auth),
                        "auth_hint": auth,
                        "file": rel,
                        "line": ln,
                    })

            elif ext == ".php":
                m = PHP_LARAVEL_RE.search(line)
                if m:
                    method, route = m.group(1).upper(), m.group(2)
                    auth = _detect_inline_route_auth(lines, idx)
                    endpoints.append({
                        "framework": "Laravel",
                        "method": method,
                        "path": route,
                        "params": _extract_params(route),
                        "auth_detected": bool(auth),
                        "auth_hint": auth,
                        "file": rel,
                        "line": ln,
                    })

    unauthenticated = sum(1 for ep in endpoints if not ep["auth_detected"])
    return {
        "total_endpoints": len(endpoints),
        "endpoints_without_visible_auth": unauthenticated,
        "endpoints": endpoints,
    }