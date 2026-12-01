from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

from app.core.config import settings
from app.core.security import mask_secret
from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS, ProjectInventory, analyze_project
from app.engines.builtin_sast import BuiltinSastAnalyzer
from app.engines.sbom import generate_cyclonedx_sbom
from app.schemas.finding import Confidence, Finding, Severity


@dataclass
class ScanOptions:
    offline_mode: bool = settings.offline_mode
    enable_sast: bool = True
    enable_secrets: bool = True
    enable_sca: bool = True
    enable_iac: bool = True


SECRET_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("Hardcoded AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), "CWE-798"),
    (
        "Hardcoded Password / Secret Assignment",
        re.compile(r"(?i)(password|passwd|api_key|jwt_secret|secret_key)\s*[:=]\s*['\"][^'\" ]{6,}['\"]"),
        "CWE-798",
    ),
    ("Private Key Material", re.compile(r"-----BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY-----"), "CWE-321"),
]


def extract_code_context(file_path: Path, line_no: int, context_lines: int = 2) -> str:
    """Return surrounding source lines with line numbers for consultant validation (AT-09)."""
    if not file_path.exists() or not file_path.is_file():
        return ""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    start = max(1, line_no - context_lines)
    end = min(len(lines), line_no + context_lines)
    return "\n".join(f"{idx:>4} | {lines[idx - 1]}" for idx in range(start, end + 1))


def _cvss_to_severity(score: float | None, label: str = "") -> Severity:
    upper = label.upper()
    if upper in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return Severity[upper]
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def _rel_path(raw_path: str, target_dir: Path) -> str:
    try:
        p = Path(raw_path)
        if p.is_absolute():
            return str(p.resolve().relative_to(target_dir.resolve())).replace("\\", "/")
    except ValueError:
        pass
    return raw_path.replace("\\", "/")


class ScanOrchestrator:
    """Coordinates Semgrep, Gitleaks, OSV-Scanner, Checkov, and CycloneDX SBOM generation."""

    def __init__(self, rules_dir: Path | None = None) -> None:
        self.rules_dir = rules_dir or settings.rules_dir

    def check_installed_engines(self) -> dict:
        return {
            "semgrep": shutil.which("semgrep") is not None,
            "gitleaks": shutil.which("gitleaks") is not None,
            "osv-scanner": shutil.which("osv-scanner") is not None,
            "checkov": shutil.which("checkov") is not None,
        }

    def run_scan(self, target_dir: Path, options: ScanOptions | None = None) -> dict:
        opts = options or ScanOptions()
        inventory: ProjectInventory = analyze_project(target_dir)
        sbom = generate_cyclonedx_sbom(target_dir, project_name=inventory.project_name)
        findings: List[Finding] = []
        engine_logs: List[str] = []

        if opts.enable_sast:
            sast_findings, log = self._run_semgrep(target_dir, opts.offline_mode)
            findings.extend(sast_findings)
            engine_logs.append(log)

        if opts.enable_secrets:
            sec_findings, log = self._run_secrets_scan(target_dir)
            findings.extend(sec_findings)
            engine_logs.append(log)

        if opts.enable_sca:
            sca_findings, log = self._run_osv(target_dir, opts.offline_mode)
            findings.extend(sca_findings)
            engine_logs.append(log)

        if opts.enable_iac:
            iac_findings, log = self._run_checkov(target_dir, opts.offline_mode)
            findings.extend(iac_findings)
            engine_logs.append(log)

        return {
            "project": inventory.__dict__,
            "offline_mode": opts.offline_mode,
            "db_metadata": settings.load_db_metadata(),
            "engines_available": self.check_installed_engines(),
            "engine_logs": engine_logs,
            "dependencies_count": len(sbom.get("components", [])),
            "sbom": sbom,
            "findings": [f.model_dump() for f in findings],
        }

    @staticmethod
    def parse_gitleaks_json(raw_json: str, target_dir: Path) -> List[Finding]:
        if not raw_json.strip():
            return []
        try:
            items = json.loads(raw_json)
        except json.JSONDecodeError:
            return []
        if not isinstance(items, list):
            return []

        findings: List[Finding] = []
        for idx, item in enumerate(items, start=1):
            secret_raw = str(item.get("Secret", ""))
            line_text = str(item.get("Match", secret_raw))
            masked_snippet = line_text.replace(secret_raw, mask_secret(secret_raw)) if secret_raw else mask_secret(line_text)
            rule_id = str(item.get("RuleID", "gitleaks-secret"))
            findings.append(
                Finding(
                    finding_id=f"TIR-GL-{idx:04d}",
                    vulnerability_name=f"Exposed Secret: {item.get('Description', rule_id)}",
                    severity=Severity.HIGH,
                    cwe="CWE-798",
                    owasp_mapping="A02:2021 - Cryptographic Failures",
                    affected_file=_rel_path(str(item.get("File", "unknown")), target_dir),
                    line_start=int(item.get("StartLine", 1)),
                    line_end=int(item.get("EndLine", item.get("StartLine", 1))),
                    code_snippet=masked_snippet.strip(),
                    description=f"Gitleaks detected exposed credential matching rule '{rule_id}'.",
                    impact="Unauthorized access to accounts, cloud infrastructure, or sensitive APIs.",
                    attack_scenario="An adversary with source or artifact access extracts and replays the secret.",
                    recommendation="Immediately revoke/rotate the secret, purge it from Git history, and store credentials in a secret manager.",
                    confidence=Confidence.HIGH,
                    source_engine="Gitleaks",
                    rule_id=rule_id,
                    is_secret=True,
                )
            )
        return findings

    @staticmethod
    def parse_osv_json(raw_json: str, target_dir: Path) -> List[Finding]:
        if not raw_json.strip():
            return []
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return []

        findings: List[Finding] = []
        counter = 0
        for result in data.get("results", []):
            manifest_path = _rel_path(str(result.get("source", {}).get("path", "dependencies")), target_dir)
            for pkg_entry in result.get("packages", []):
                pkg_info = pkg_entry.get("package", {})
                pkg_name = pkg_info.get("name", "unknown-package")
                pkg_ver = pkg_info.get("version", "unknown")
                ecosystem = pkg_info.get("ecosystem", "unknown")

                for vuln in pkg_entry.get("vulnerabilities", []):
                    counter += 1
                    vuln_id = vuln.get("id", f"OSV-{counter}")
                    aliases = vuln.get("aliases", [])
                    cve_list = [a for a in aliases if str(a).startswith("CVE-")]
                    primary_ref = cve_list[0] if cve_list else vuln_id

                    # Extract recommended fixed version where present
                    fixed_versions: List[str] = []
                    for affected in vuln.get("affected", []):
                        for rng in affected.get("ranges", []):
                            for ev in rng.get("events", []):
                                if "fixed" in ev:
                                    fixed_versions.append(str(ev["fixed"]))

                    score_val: float | None = None
                    sev_label = str(vuln.get("database_specific", {}).get("severity", ""))
                    for sev_entry in vuln.get("severity", []):
                        raw_score = str(sev_entry.get("score", ""))
                        try:
                            score_val = float(raw_score)
                        except ValueError:
                            pass

                    fix_text = (
                        f"Upgrade {pkg_name} to version {', '.join(sorted(set(fixed_versions)))} or later."
                        if fixed_versions
                        else f"Upgrade {pkg_name} to a patched release or replace with a maintained alternative."
                    )

                    findings.append(
                        Finding(
                            finding_id=f"TIR-SCA-{counter:04d}",
                            vulnerability_name=f"Vulnerable Dependency: {pkg_name}@{pkg_ver} ({primary_ref})",
                            severity=_cvss_to_severity(score_val, sev_label),
                            cwe="CWE-1395",
                            owasp_mapping="A06:2021 - Vulnerable and Outdated Components",
                            affected_file=manifest_path,
                            line_start=1,
                            line_end=1,
                            code_snippet=f"{ecosystem} package {pkg_name}=={pkg_ver} ({primary_ref})",
                            description=vuln.get("summary") or vuln.get("details", f"Known vulnerability {primary_ref} in {pkg_name}."),
                            impact="Exploitation of third-party library weaknesses can compromise application confidentiality, integrity, or availability.",
                            attack_scenario=f"An attacker triggers {primary_ref} against the application running {pkg_name} {pkg_ver}.",
                            recommendation=fix_text,
                            confidence=Confidence.HIGH,
                            source_engine="OSV-Scanner",
                            rule_id=primary_ref,
                        )
                    )
        return findings

    @staticmethod
    def parse_checkov_json(raw_json: str, target_dir: Path) -> List[Finding]:
        if not raw_json.strip():
            return []
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError:
            return []

        blocks = payload if isinstance(payload, list) else [payload]
        findings: List[Finding] = []
        counter = 0

        for block in blocks:
            failed_checks = block.get("results", {}).get("failed_checks", [])
            for chk in failed_checks:
                counter += 1
                line_range = chk.get("file_line_range") or [1, 1]
                start_line = int(line_range[0]) if len(line_range) >= 1 else 1
                end_line = int(line_range[1]) if len(line_range) >= 2 else start_line
                rel = _rel_path(str(chk.get("file_path", "iac")).lstrip("/"), target_dir)
                check_id = str(chk.get("check_id", f"CKV-{counter}"))
                sev_str = str(chk.get("severity") or "MEDIUM")

                findings.append(
                    Finding(
                        finding_id=f"TIR-IAC-{counter:04d}",
                        vulnerability_name=chk.get("check_name", f"IaC Misconfiguration ({check_id})"),
                        severity=_cvss_to_severity(None, sev_str),
                        cwe="CWE-16",
                        owasp_mapping="A05:2021 - Security Misconfiguration",
                        affected_file=rel,
                        line_start=start_line,
                        line_end=end_line,
                        code_snippet=f"Resource: {chk.get('resource', 'N/A')} ({check_id})",
                        description=f"Checkov rule {check_id} failed on {rel}: {chk.get('check_name', '')}.",
                        impact="Insecure infrastructure or container configuration increases attack surface and privilege escalation risk.",
                        attack_scenario="An attacker exploits exposed services, weak container privileges, or misconfigured cloud controls.",
                        recommendation=chk.get("guideline") or f"Remediate {check_id} according to infrastructure hardening baselines.",
                        confidence=Confidence.HIGH,
                        source_engine="Checkov",
                        rule_id=check_id,
                    )
                )
        return findings

    def _run_semgrep(self, target_dir: Path, offline_mode: bool) -> Tuple[List[Finding], str]:
        if not shutil.which("semgrep"):
            builtin_findings = BuiltinSastAnalyzer().scan(target_dir)
            return builtin_findings, f"semgrep unavailable; TIRscr built-in AST/SAST completed with {len(builtin_findings)} finding(s)."

        cmd = [
            "semgrep", "scan",
            "--config", str(self.rules_dir),
            "--json",
            "--metrics=off",
            "--no-git-ignore",
            str(target_dir),
        ]
        if offline_mode:
            cmd.append("--disable-version-check")

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        findings: List[Finding] = []
        if proc.stdout.strip():
            try:
                data = json.loads(proc.stdout)
                for idx, item in enumerate(data.get("results", []), start=1):
                    extra = item.get("extra", {})
                    meta = extra.get("metadata", {})
                    sev_raw = extra.get("severity", "WARNING").upper()
                    sev_map = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
                    start_line = item.get("start", {}).get("line", 1)
                    end_line = item.get("end", {}).get("line", start_line)
                    raw_path = Path(item["path"])
                    snippet = extract_code_context(raw_path, start_line) or extra.get("lines", "").strip()
                    findings.append(
                        Finding(
                            finding_id=f"TIR-SAST-{idx:04d}",
                            vulnerability_name=meta.get("short_title", item.get("check_id", "SAST Finding")),
                            severity=sev_map.get(sev_raw, Severity.MEDIUM),
                            cwe=", ".join(meta.get("cwe", ["CWE-Unknown"])) if isinstance(meta.get("cwe"), list) else str(meta.get("cwe", "CWE-Unknown")),
                            owasp_mapping=", ".join(meta.get("owasp", ["OWASP-Unmapped"])) if isinstance(meta.get("owasp"), list) else str(meta.get("owasp", "OWASP-Unmapped")),
                            affected_file=_rel_path(str(raw_path), target_dir),
                            line_start=start_line,
                            line_end=end_line,
                            code_snippet=snippet,
                            description=extra.get("message", ""),
                            impact=meta.get("impact", "Review exploitability in application context."),
                            attack_scenario=meta.get("attack_scenario", "Untrusted input reaching a security-sensitive sink."),
                            recommendation=meta.get("remediation", "Apply secure coding controls and input validation."),
                            confidence=Confidence.HIGH if meta.get("confidence") == "HIGH" else Confidence.MEDIUM,
                            source_engine="Semgrep",
                            rule_id=item.get("check_id"),
                        )
                    )
            except json.JSONDecodeError:
                return [], "semgrep returned non-JSON output."
        return findings, f"semgrep completed with {len(findings)} finding(s)."

    def _run_secrets_scan(self, target_dir: Path) -> Tuple[List[Finding], str]:
        findings: List[Finding] = []
        gitleaks_used = False

        if shutil.which("gitleaks"):
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
                report_file = Path(tf.name)
            try:
                cmd = [
                    "gitleaks", "detect",
                    "--no-git",
                    "--source", str(target_dir),
                    "--report-format", "json",
                    "--report-path", str(report_file),
                    "--exit-code", "0",
                ]
                subprocess.run(cmd, capture_output=True, text=True, check=False)
                if report_file.exists():
                    findings.extend(self.parse_gitleaks_json(report_file.read_text(encoding="utf-8", errors="ignore"), target_dir))
                    gitleaks_used = True
            finally:
                report_file.unlink(missing_ok=True)

        # Built-in offline regex baseline (always runs as safety net when gitleaks is absent)
        if not gitleaks_used:
            counter = 0
            for path in target_dir.rglob("*"):
                if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts) or not path.is_file():
                    continue
                try:
                    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                for line_no, line in enumerate(lines, start=1):
                    for title, pattern, cwe in SECRET_PATTERNS:
                        match = pattern.search(line)
                        if match:
                            counter += 1
                            masked_line = line.replace(match.group(0), mask_secret(match.group(0)))
                            findings.append(
                                Finding(
                                    finding_id=f"TIR-SEC-{counter:04d}",
                                    vulnerability_name=title,
                                    severity=Severity.HIGH,
                                    cwe=cwe,
                                    owasp_mapping="A02:2021 - Cryptographic Failures",
                                    affected_file=_rel_path(str(path), target_dir),
                                    line_start=line_no,
                                    line_end=line_no,
                                    code_snippet=masked_line.strip(),
                                    description=f"Potential exposed credential or key material detected ({title}).",
                                    impact="Unauthorized access to infrastructure, databases, or third-party APIs.",
                                    attack_scenario="An attacker with repository or artifact access extracts the secret and authenticates.",
                                    recommendation="Revoke/rotate the exposed credential immediately and migrate secrets to a vault or environment variables.",
                                    confidence=Confidence.MEDIUM,
                                    source_engine="TIRscr-Secrets",
                                    is_secret=True,
                                )
                            )
        engine_label = "gitleaks" if gitleaks_used else "TIRscr-Secrets baseline"
        return findings, f"{engine_label} completed with {len(findings)} finding(s)."

    def _run_osv(self, target_dir: Path, offline_mode: bool) -> Tuple[List[Finding], str]:
        if not shutil.which("osv-scanner"):
            return [], "osv-scanner not installed; skipped SCA dependency scan."
        cmd = ["osv-scanner", "--recursive", "--format=json", str(target_dir)]
        if offline_mode:
            cmd.extend(["--offline", "--local-db-path", str(settings.db_cache_dir / "osv")])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        findings = self.parse_osv_json(proc.stdout, target_dir)
        return findings, f"osv-scanner completed with {len(findings)} finding(s) (offline={offline_mode})."

    def _run_checkov(self, target_dir: Path, offline_mode: bool) -> Tuple[List[Finding], str]:
        if not shutil.which("checkov"):
            return [], "checkov not installed; skipped IaC configuration scan."
        cmd = ["checkov", "-d", str(target_dir), "-o", "json", "--quiet"]
        if offline_mode:
            cmd.append("--skip-download")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        findings = self.parse_checkov_json(proc.stdout, target_dir)
        return findings, f"checkov completed with {len(findings)} finding(s) (offline={offline_mode})."