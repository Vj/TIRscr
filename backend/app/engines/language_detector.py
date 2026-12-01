from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set

DEFAULT_EXCLUDED_DIRS: Set[str] = {
    ".git", ".svn", ".hg", "node_modules", "vendor", "dist", "build",
    "target", "bin", "obj", "__pycache__", ".venv", "venv", ".idea", ".vscode",
}

EXTENSION_TO_LANGUAGE: Dict[str, str] = {
    # Phase 1
    ".java": "Java",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".py": "Python",
    ".php": "PHP",
    # Phase 2
    ".cs": "C#",
    ".go": "Go",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".swift": "Swift",
    ".m": "Objective-C",
    # Phase 3
    ".c": "C",
    ".h": "C/C++",
    ".cpp": "C++",
    ".hpp": "C++",
    ".rb": "Ruby",
    ".dart": "Dart",
}

CONFIG_FILENAMES: Set[str] = {
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    ".env", ".env.example", "Jenkinsfile",
}

DEPENDENCY_FILES: Dict[str, str] = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "requirements.txt": "PyPI",
    "pyproject.toml": "PyPI",
    "Pipfile.lock": "PyPI",
    "pom.xml": "Maven",
    "build.gradle": "Gradle",
    "build.gradle.kts": "Gradle",
    "composer.json": "Composer",
    "composer.lock": "Composer",
    "go.mod": "Go",
}


@dataclass
class ProjectInventory:
    project_name: str
    root_path: str
    total_files: int = 0
    total_loc: int = 0
    languages: Dict[str, int] = field(default_factory=dict)
    frameworks: List[str] = field(default_factory=list)
    dependency_manifests: List[Dict[str, str]] = field(default_factory=list)
    config_files: List[str] = field(default_factory=list)


def _detect_frameworks(root: Path) -> List[str]:
    found: Set[str] = set()

    pkg_json = root / "package.json"
    if pkg_json.exists():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            if "express" in deps:
                found.add("Node.js / Express")
            if "react" in deps:
                found.add("React")
            if "@angular/core" in deps:
                found.add("Angular")
        except json.JSONDecodeError:
            pass

    for py_manifest in ("requirements.txt", "pyproject.toml"):
        p = root / py_manifest
        if p.exists():
            content = p.read_text(encoding="utf-8", errors="ignore").lower()
            if "django" in content:
                found.add("Django")
            if "flask" in content:
                found.add("Flask")
            if "fastapi" in content:
                found.add("FastAPI")

    for java_manifest in ("pom.xml", "build.gradle", "build.gradle.kts"):
        p = root / java_manifest
        if p.exists():
            content = p.read_text(encoding="utf-8", errors="ignore").lower()
            if "spring-boot" in content:
                found.add("Spring Boot")

    composer = root / "composer.json"
    if composer.exists():
        content = composer.read_text(encoding="utf-8", errors="ignore").lower()
        if "laravel/framework" in content:
            found.add("Laravel")

    if list(root.glob("*.csproj")):
        found.add("ASP.NET / .NET")

    return sorted(found)


def analyze_project(root_dir: Path, extra_excludes: Set[str] | None = None) -> ProjectInventory:
    excludes = DEFAULT_EXCLUDED_DIRS | (extra_excludes or set())
    lang_counter: Counter[str] = Counter()
    dep_manifests: List[Dict[str, str]] = []
    config_files: List[str] = []
    total_files = 0
    total_loc = 0

    for path in root_dir.rglob("*"):
        if any(part in excludes for part in path.parts):
            continue
        if not path.is_file():
            continue

        rel = str(path.relative_to(root_dir))
        total_files += 1

        if path.name in DEPENDENCY_FILES:
            dep_manifests.append({"file": rel, "ecosystem": DEPENDENCY_FILES[path.name]})

        if path.name in CONFIG_FILENAMES or path.suffix in {".tf", ".tfvars", ".yaml", ".yml"}:
            config_files.append(rel)

        lang = EXTENSION_TO_LANGUAGE.get(path.suffix.lower())
        if lang:
            lang_counter[lang] += 1
            try:
                with path.open("r", encoding="utf-8", errors="ignore") as f:
                    total_loc += sum(1 for _ in f)
            except OSError:
                pass

    return ProjectInventory(
        project_name=root_dir.name,
        root_path=str(root_dir.resolve()),
        total_files=total_files,
        total_loc=total_loc,
        languages=dict(lang_counter),
        frameworks=_detect_frameworks(root_dir),
        dependency_manifests=dep_manifests,
        config_files=sorted(config_files),
    )
