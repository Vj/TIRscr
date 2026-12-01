from __future__ import annotations

import json
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS

REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.\-+*]+)?")


def _make_component(name: str, version: str, ecosystem: str, purl_type: str, source_file: str) -> Dict:
    clean_ver = version.strip().lstrip("^~>=<! ") if version else "unknown"
    purl = f"pkg:{purl_type}/{name}@{clean_ver}" if clean_ver != "unknown" else f"pkg:{purl_type}/{name}"
    return {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "version": clean_ver,
        "purl": purl,
        "properties": [
            {"name": "tirscr:ecosystem", "value": ecosystem},
            {"name": "tirscr:manifest", "value": source_file},
        ],
    }


def _parse_requirements_txt(path: Path, rel: str) -> List[Dict]:
    comps: List[Dict] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        m = REQ_LINE_RE.match(line)
        if m:
            comps.append(_make_component(m.group(1), m.group(2) or "unknown", "PyPI", "pypi", rel))
    return comps


def _parse_package_json(path: Path, rel: str) -> List[Dict]:
    comps: List[Dict] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return comps
    for section in ("dependencies", "devDependencies"):
        for pkg, ver in data.get(section, {}).items():
            comps.append(_make_component(pkg, str(ver), "npm", "npm", rel))
    return comps


def _parse_composer_json(path: Path, rel: str) -> List[Dict]:
    comps: List[Dict] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return comps
    for pkg, ver in data.get("require", {}).items():
        if pkg == "php" or pkg.startswith("ext-"):
            continue
        comps.append(_make_component(pkg, str(ver), "Composer", "composer", rel))
    return comps


def _parse_pom_xml(path: Path, rel: str) -> List[Dict]:
    comps: List[Dict] = []
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8", errors="ignore"))
    except ET.ParseError:
        return comps
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0] + "}"
    for dep in root.findall(f".//{ns}dependency"):
        group_el = dep.find(f"{ns}groupId")
        art_el = dep.find(f"{ns}artifactId")
        ver_el = dep.find(f"{ns}version")
        if art_el is not None and art_el.text:
            group = group_el.text.strip() if group_el is not None and group_el.text else ""
            name = f"{group}/{art_el.text.strip()}" if group else art_el.text.strip()
            ver = ver_el.text.strip() if ver_el is not None and ver_el.text else "unknown"
            comps.append(_make_component(name, ver, "Maven", "maven", rel))
    return comps


def generate_cyclonedx_sbom(root_dir: Path, project_name: str | None = None) -> Dict:
    components: List[Dict] = []
    seen: set[str] = set()

    for path in root_dir.rglob("*"):
        if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts) or not path.is_file():
            continue
        rel = str(path.relative_to(root_dir)).replace("\\", "/")
        parsed: List[Dict] = []
        if path.name == "requirements.txt":
            parsed = _parse_requirements_txt(path, rel)
        elif path.name == "package.json":
            parsed = _parse_package_json(path, rel)
        elif path.name == "composer.json":
            parsed = _parse_composer_json(path, rel)
        elif path.name == "pom.xml":
            parsed = _parse_pom_xml(path, rel)

        for comp in parsed:
            key = f"{comp['purl']}|{rel}"
            if key not in seen:
                seen.add(key)
                components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "Staarken InfoSec",
                    "name": "TIRscr",
                    "version": "0.3.0",
                }
            ],
            "component": {
                "type": "application",
                "name": project_name or root_dir.name,
            },
        },
        "components": components,
    }