from __future__ import annotations

import ast
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List

import httpx

from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS
from app.services.local_llm_triage import validate_loopback_endpoint

DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/(.+)$", re.MULTILINE)


def extract_git_diff(repo_dir: Path, base_ref: str = "HEAD~1") -> str:
    """Extract unified git diff from a local repository without network access."""
    if not (repo_dir / ".git").exists():
        raise ValueError(f"Directory is not a Git repository: {repo_dir}")

    proc = subprocess.run(
        ["git", "diff", base_ref],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        # Fallback for single-commit repositories: diff against empty tree
        empty_tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        proc = subprocess.run(
            ["git", "diff", empty_tree, "HEAD"],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    return proc.stdout


def extract_modified_files_from_diff(diff_text: str) -> List[str]:
    files: List[str] = []
    for m in DIFF_FILE_RE.finditer(diff_text or ""):
        rel = m.group(1).strip()
        if rel and rel != "/dev/null" and rel not in files:
            files.append(rel)
    return files


def build_ast_codebase_context(repo_dir: Path | None, modified_files: List[str], max_chars: int = 6000) -> str:
    """
    Build structural AST & signature context for modified files and related modules
    so the local LLM evaluates breaking changes, edge cases, and missing tests accurately.
    """
    if repo_dir is None or not repo_dir.exists():
        return "No local repository directory provided; analyzing unified diff directly."

    blocks: List[str] = []
    targets: List[Path] = []
    for rel in modified_files:
        cand = (repo_dir / rel).resolve()
        if str(cand).startswith(str(repo_dir.resolve())) and cand.is_file():
            targets.append(cand)

    if not targets:
        for p in sorted(repo_dir.rglob("*.py"))[:10]:
            if not any(part in DEFAULT_EXCLUDED_DIRS for part in p.parts):
                targets.append(p)

    for path in targets[:15]:
        rel = str(path.relative_to(repo_dir)).replace("\\", "/")
        if path.suffix.lower() == ".py":
            try:
                src = path.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(src, filename=rel)
                imports: List[str] = []
                defs: List[str] = []
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imports.extend(a.name for a in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imports.append(node.module)
                    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        args = [a.arg for a in node.args.args]
                        defs.append(f"def {node.name}({', '.join(args)}) [line {node.lineno}]")
                    elif isinstance(node, ast.ClassDef):
                        defs.append(f"class {node.name} [line {node.lineno}]")
                blocks.append(
                    f"File: {rel}\n"
                    f"  Imports: {', '.join(sorted(set(imports))) or 'none'}\n"
                    f"  Symbols: {'; '.join(defs) or 'none'}"
                )
            except (OSError, SyntaxError):
                continue
        else:
            try:
                header_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()[:25]
                blocks.append(f"File: {rel}\n" + "\n".join(f"  {ln}" for ln in header_lines))
            except OSError:
                continue

    combined = "\n\n".join(blocks)
    return combined[:max_chars] if combined else "No parseable symbols extracted."


def run_local_ai_diff_review(
    *,
    diff_text: str,
    repo_dir: Path | None,
    base_url: str,
    model: str,
    timeout_seconds: float = 60.0,
) -> Dict[str, Any]:
    """
    Run a strictly localhost-only Ollama review on a code diff + AST repository context.
    Returns semantic/concurrency bugs, breaking changes/architectural drift,
    missing unit/integration test suggestions, and code quality/performance notes.
    """
    if not diff_text or not diff_text.strip():
        raise ValueError("Diff content is empty; nothing to review.")

    safe_url = validate_loopback_endpoint(base_url)
    modified_files = extract_modified_files_from_diff(diff_text)
    ast_context = build_ast_codebase_context(repo_dir, modified_files)

    prompt = (
        "You are a principal software & application security engineer performing a strict local code review. "
        "Analyze the unified git diff and AST symbol context below, and respond ONLY with a valid JSON object "
        "having these exact four array keys:\n"
        '1. "semantic_and_concurrency_bugs": list of objects {"file", "line_hint", "severity", "issue", "recommendation"} '
        "(logical flaws, missing edge cases, race conditions/concurrency issues, bad iteration patterns).\n"
        '2. "architectural_drift_and_breaking_changes": list of objects {"file", "impact", "issue", "recommendation"} '
        "(signature breaks, contract mismatches, layer violations).\n"
        '3. "missing_test_coverage": list of objects {"target_function", "test_type", "scenario", "suggested_test_outline"} '
        "(missing unit or integration tests for modified logic or input handling).\n"
        '4. "code_quality_and_performance": list of objects {"file", "category", "issue", "recommendation"} '
        "(readability, maintainability, N+1 or algorithmic performance bottlenecks).\n\n"
        f"=== AST CODEBASE CONTEXT ===\n{ast_context}\n\n"
        f"=== UNIFIED GIT DIFF ===\n{diff_text[:14000]}\n"
    )

    resp = httpx.post(
        f"{safe_url}/api/generate",
        json={
            "model": model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
        },
        timeout=timeout_seconds,
    )
    resp.raise_for_status()
    raw_response = str(resp.json().get("response", "")).strip()

    try:
        parsed = json.loads(raw_response)
    except json.JSONDecodeError:
        parsed = {
            "semantic_and_concurrency_bugs": [],
            "architectural_drift_and_breaking_changes": [],
            "missing_test_coverage": [],
            "code_quality_and_performance": [
                {"file": "diff", "category": "parse_fallback", "issue": raw_response[:500], "recommendation": "Review manually."}
            ],
        }

    sem = parsed.get("semantic_and_concurrency_bugs") or []
    drift = parsed.get("architectural_drift_and_breaking_changes") or []
    tests = parsed.get("missing_test_coverage") or []
    qual = parsed.get("code_quality_and_performance") or []

    return {
        "local_only": True,
        "model": model,
        "endpoint": safe_url,
        "modified_files": modified_files,
        "summary": {
            "semantic_bugs_count": len(sem),
            "breaking_changes_count": len(drift),
            "missing_tests_count": len(tests),
            "quality_perf_count": len(qual),
        },
        "semantic_and_concurrency_bugs": sem,
        "architectural_drift_and_breaking_changes": drift,
        "missing_test_coverage": tests,
        "code_quality_and_performance": qual,
    }