from __future__ import annotations

import json
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set

from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS

REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.\-+*]+)?")
PYPROJECT_LIC_RE = re.compile(r"""^\s*license\s*=\s*(?:\{\s*text\s*=\s*)?['"]([^'"]+)['"]""", re.MULTILINE)
GRADLE_DEP_RE = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-+]+)['"]\s*\)?"""
)
RESTRICTIVE_COPYLEFT_RE = re.compile(r"\b(?:AGPL|GPL|SSPL|EUPL)\b", re.IGNORECASE)


def _make_component(
    name: str,
    version: str,
    ecosystem: str,
    purl_type: str,
    source_file: str,
    license_id: str | None = None,
    scope: str = "direct",
) -> Dict[str, Any]:
    clean_ver = version.strip().lstrip("^~>=<! ") if version else "unknown"
    purl = f"pkg:{purl_type}/{name}@{clean_ver}" if clean_ver != "unknown" else f"pkg:{purl_type}/{name}"
    comp: Dict[str, Any] = {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "version": clean_ver,
        "purl": purl,
        "properties": [
            {"name": "tirscr:ecosystem", "value": ecosystem},
            {"name": "tirscr:manifest", "value": source_file},
            {"name": "tirscr:dependency_scope", "value": scope},
        ],
    }
    if license_id:
        comp["licenses"] = [{"license": {"id": license_id}}]
    return comp


def _parse_requirements_txt(path: Path, rel: str) -> List[Dict[str, Any]]:
    comps: List[Dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        m = REQ_LINE_RE.match(line)
        if m:
            comps.append(_make_component(m.group(1), m.group(2) or "unknown", "PyPI", "pypi", rel))
    return comps


def _parse_package_json(path: Path, rel: str) -> List[Dict[str, Any]]:
    comps: List[Dict[str, Any]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return comps

    pkg_lic = data.get("license")
    lic_str = str(pkg_lic) if isinstance(pkg_lic, str) else None
    if data.get("name") and lic_str:
        comps.append(_make_component(str(data["name"]), str(data.get("version", "0.0.0")), "npm", "npm", rel, lic_str))

    for section in ("dependencies", "devDependencies"):
        for pkg, ver in data.get(section, {}).items():
            comps.append(_make_component(pkg, str(ver), "npm", "npm", rel))
    return comps


def _parse_package_lock_json(path: Path, rel: str) -> List[Dict[str, Any]]:
    comps: List[Dict[str, Any]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return comps

    # Lockfile v2/v3 ("packages")
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or pkg_path.split("node_modules/")[-1]
            ver = str(meta.get("version", "unknown"))
            lic = meta.get("license") if isinstance(meta.get("license"), str) else None
            scope = "transitive" if pkg_path.count("node_modules/") > 1 else "direct"
            comps.append(_make_component(str(name), ver, "npm", "npm", rel, lic, scope=scope))
        return comps

    # Lockfile v1 ("dependencies")
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name, meta in deps.items():
            if isinstance(meta, dict):
                comps.append(_make_component(str(name), str(meta.get("version", "unknown")), "npm", "npm", rel, scope="transitive"))
    return comps


def _parse_composer_json(path: Path, rel: str) -> List[Dict[str, Any]]:
    comps: List[Dict[str, Any]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return comps

    lic = data.get("license")
    lic_str = ", ".join(lic) if isinstance(lic, list) else (str(lic) if isinstance(lic, str) else None)
    if data.get("name") and lic_str:
        comps.append(_make_component(str(data["name"]), str(data.get("version", "0.0.0")), "Composer", "composer", rel, lic_str))

    for pkg, ver in data.get("require", {}).items():
        if pkg == "php" or pkg.startswith("ext-"):
            continue
        comps.append(_make_component(pkg, str(ver), "Composer", "composer", rel))
    return comps


def _parse_composer_lock(path: Path, rel: str) -> List[Dict[str, Any]]:
    comps: List[Dict[str, Any]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return comps
    for section in ("packages", "packages-dev"):
        for item in data.get(section, []):
            if not isinstance(item, dict) or not item.get("name"):
                continue
            lics = item.get("license")
            lic_str = ", ".join(lics) if isinstance(lics, list) else (str(lics) if isinstance(lics, str) else None)
            comps.append(
                _make_component(
                    str(item["name"]),
                    str(item.get("version", "unknown")).lstrip("v"),
                    "Composer",
                    "composer",
                    rel,
                    lic_str,
                    scope="transitive",
                )
            )
    return comps


def _parse_pyproject_toml(path: Path, rel: str) -> List[Dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    lic_m = PYPROJECT_LIC_RE.search(text)
    name_m = re.search(r"""^\s*name\s*=\s*['"]([^'"]+)['"]""", text, re.MULTILINE)
    ver_m = re.search(r"""^\s*version\s*=\s*['"]([^'"]+)['"]""", text, re.MULTILINE)
    if name_m and lic_m:
        return [_make_component(name_m.group(1), ver_m.group(1) if ver_m else "0.0.0", "PyPI", "pypi", rel, lic_m.group(1))]
    return []


def _parse_pom_xml(path: Path, rel: str) -> List[Dict[str, Any]]:
    comps: List[Dict[str, Any]] = []
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8", errors="ignore"))
    except ET.ParseError:
        return comps
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0] + "}"

    proj_lic_el = root.find(f".//{ns}licenses/{ns}license/{ns}name")
    proj_art_el = root.find(f"{ns}artifactId")
    proj_ver_el = root.find(f"{ns}version")
    if proj_art_el is not None and proj_art_el.text and proj_lic_el is not None and proj_lic_el.text:
        comps.append(
            _make_component(
                proj_art_el.text.strip(),
                proj_ver_el.text.strip() if proj_ver_el is not None and proj_ver_el.text else "0.0.0",
                "Maven",
                "maven",
                rel,
                proj_lic_el.text.strip(),
            )
        )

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


def _parse_gradle(path: Path, rel: str) -> List[Dict[str, Any]]:
    comps: List[Dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    for m in GRADLE_DEP_RE.finditer(text):
        comps.append(_make_component(f"{m.group(1)}/{m.group(2)}", m.group(3), "Gradle", "maven", rel))
    return comps


def _parse_csproj(path: Path, rel: str) -> List[Dict[str, Any]]:
    comps: List[Dict[str, Any]] = []
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8", errors="ignore"))
    except ET.ParseError:
        return comps
    for ref in root.findall(".//PackageReference"):
        pkg = ref.attrib.get("Include") or ref.attrib.get("Update")
        ver = ref.attrib.get("Version") or (ref.findtext("Version") or "unknown")
        if pkg:
            comps.append(_make_component(pkg.strip(), ver.strip(), "NuGet", "nuget", rel))
    return comps


def generate_cyclonedx_sbom(
    root_dir: Path,
    project_name: str | None = None,
    extra_excludes: Set[str] | None = None,
) -> Dict[str, Any]:
    excludes = DEFAULT_EXCLUDED_DIRS | (extra_excludes or set())
    components: List[Dict[str, Any]] = []
    seen: set[str] = set()

    for path in root_dir.rglob("*"):
        if any(part in excludes for part in path.parts) or not path.is_file():
            continue
        rel = str(path.relative_to(root_dir)).replace("\\", "/")
        parsed: List[Dict[str, Any]] = []
        if path.name == "requirements.txt":
            parsed = _parse_requirements_txt(path, rel)
        elif path.name == "package.json":
            parsed = _parse_package_json(path, rel)
        elif path.name == "package-lock.json":
            parsed = _parse_package_lock_json(path, rel)
        elif path.name == "composer.json":
            parsed = _parse_composer_json(path, rel)
        elif path.name == "composer.lock":
            parsed = _parse_composer_lock(path, rel)
        elif path.name == "pyproject.toml":
            parsed = _parse_pyproject_toml(path, rel)
        elif path.name == "pom.xml":
            parsed = _parse_pom_xml(path, rel)
        elif path.name in {"build.gradle", "build.gradle.kts"}:
            parsed = _parse_gradle(path, rel)
        elif path.suffix.lower() == ".csproj":
            parsed = _parse_csproj(path, rel)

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
            "tools": [{"vendor": "Staarken InfoSec", "name": "TIRscr", "version": "1.6.0"}],
            "component": {"type": "application", "name": project_name or root_dir.name},
        },
        "components": components,
    }


def generate_spdx_sbom(cdx_sbom: Dict[str, Any], project_name: str = "Application") -> Dict[str, Any]:
    """Convert CycloneDX 1.5 inventory into an SPDX 2.3 JSON document (SOW Section 3.5)."""
    packages: List[Dict[str, Any]] = []
    for idx, comp in enumerate(cdx_sbom.get("components", []), start=1):
        lic_entries = comp.get("licenses") or []
        lic_id = (
            str(lic_entries[0].get("license", {}).get("id", "NOASSERTION"))
            if lic_entries
            else "NOASSERTION"
        )
        packages.append({
            "SPDXID": f"SPDXRef-Package-{idx}",
            "name": comp["name"],
            "versionInfo": comp["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": lic_id,
            "licenseDeclared": lic_id,
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": comp["purl"],
                }
            ],
        })

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"TIRscr-SPDX-{project_name}",
        "documentNamespace": f"https://staarken.local/spdx/{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Organization: Staarken InfoSec", "Tool: TIRscr-1.6.0"],
        },
        "packages": packages,
    }


def analyze_license_compliance(sbom: Dict[str, Any]) -> Dict[str, Any]:
    """Identify restrictive copyleft licenses (GPL/AGPL/SSPL/EUPL) across SBOM components."""
    components = sbom.get("components", [])
    licensed_count = 0
    copyleft_risks: List[Dict[str, str]] = []

    for comp in components:
        lic_entries = comp.get("licenses") or []
        for entry in lic_entries:
            lic_id = str(entry.get("license", {}).get("id") or entry.get("license", {}).get("name") or "").strip()
            if not lic_id:
                continue
            licensed_count += 1
            if RESTRICTIVE_COPYLEFT_RE.search(lic_id):
                copyleft_risks.append({
                    "component": comp["name"],
                    "version": comp["version"],
                    "purl": comp["purl"],
                    "license": lic_id,
                    "risk": "Strong copyleft license requires legal review prior to commercial distribution.",
                })

    return {
        "total_components": len(components),
        "licensed_components": licensed_count,
        "copyleft_risk_count": len(copyleft_risks),
        "copyleft_risks": copyleft_risks,
    }


def generate_cyclonedx_vex(
    sbom: Dict[str, Any],
    findings: Iterable[Dict[str, Any]],
    project_name: str = "Application",
) -> Dict[str, Any]:
    """Generate a CycloneDX 1.5 VEX document reflecting exploitability & triage states."""
    vex_vulns: List[Dict[str, Any]] = []

    for f in findings:
        rule_id = str(f.get("rule_id") or f.get("finding_id") or "")
        is_sca = (
            f.get("source_engine") == "OSV-Scanner"
            or "CWE-1395" in str(f.get("cwe", ""))
            or rule_id.startswith(("CVE-", "GHSA-", "OSV-"))
        )
        if not is_sca:
            continue

        val_status = str(f.get("validation_status", "Potential"))
        rem_status = str(f.get("remediation_status", "Open"))

        if val_status == "False Positive":
            state = "not_affected"
            justification = "code_not_reachable"
        elif rem_status in {"Fixed", "Retested"}:
            state = "resolved"
            justification = None
        elif val_status == "Confirmed":
            state = "exploitable"
            justification = None
        else:
            state = "in_triage"
            justification = None

        analysis: Dict[str, Any] = {
            "state": state,
            "detail": f.get("manual_notes") or f.get("description", ""),
        }
        if justification:
            analysis["justification"] = justification

        sev_lower = str(f.get("severity", "medium")).lower()
        if sev_lower == "informational":
            sev_lower = "info"

        vex_vulns.append({
            "id": rule_id or f.get("finding_id", "TIR-VEX"),
            "source": {"name": f.get("source_engine", "TIRscr")},
            "ratings": [{"severity": sev_lower, "method": "other"}],
            "description": f.get("description", ""),
            "recommendation": f.get("recommendation", ""),
            "analysis": analysis,
            "affects": [{"ref": sbom.get("serialNumber", f"urn:tirscr:{project_name}")}],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "Staarken InfoSec", "name": "TIRscr", "version": "1.6.0"}],
            "component": {"type": "application", "name": project_name},
        },
        "vulnerabilities": vex_vulns,
    }