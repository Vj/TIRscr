from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set, Tuple

from app.core.config import settings
from app.core.security import mask_secret
from app.engines.builtin_sast import BuiltinSastAnalyzer
from app.engines.cicd_ai_analyzer import CicdAiAnalyzer
from app.engines.endpoint_extractor import extract_attack_surface
from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS, ProjectInventory, analyze_project
from app.engines.mobile_analyzer import MobileAnalyzer
from app.engines.sbom import (
    analyze_license_compliance,
    generate_cyclonedx_sbom,
    generate_cyclonedx_vex,
    generate_spdx_sbom,
)
from app.schemas.finding import Confidence, Finding, Severity
from app.services.compliance import map_cwe_to_compliance, summarize_compliance
from app.services.sarif_merge import correlate_and_deduplicate
from app.services.threat_intel import ThreatIntelIndex


@dataclass
class ScanOptions:
    offline_mode: bool = settings.offline_mode
    enable_sast: bool = True
    enable_secrets: bool = True
    enable_sca: bool = True
    enable_iac: bool = True
    enable_mobile: bool = True
    enable_cicd_ai: bool = True
    enable_pii: bool = True
    enable_taint_intrafile: bool = True
    enable_interfile: bool = True
    scan_git_history: bool = True
    check_licenses: bool = False
    extra_excludes: List[str] = field(default_factory=list)
    engine_timeout_seconds: int = 300


SECRET_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("Hardcoded AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), "CWE-798"),
    (
        "Hardcoded Password / Secret Assignment",
        re.compile(r"(?i)(password|passwd|api_key|jwt_secret|secret_key)\s*[:=]\s*['\"][^'\" ]{6,}['\"]"),
        "CWE-798",
    ),
    ("Private Key Material", re.compile(r"-----BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY-----"), "CWE-321"),
]

# Contextual PII patterns (require explicit label on the line to avoid false positives on random tokens)
PAN_CONTEXT_RE = re.compile(r"(?i:(?<![A-Za-z0-9])pan(?:_no|_num|_number|_id)?(?![A-Za-z0-9]))[^\n]{0,20}\b([A-Z]{5}[0-9]{4}[A-Z])\b")
AADHAAR_CONTEXT_RE = re.compile(r"(?i:(?<![A-Za-z0-9])aadhaar(?:_no|_num|_number|_id)?(?![A-Za-z0-9]))[^\n]{0,20}\b([2-9][0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4})\b")
SSN_CONTEXT_RE = re.compile(r"(?i:(?<![A-Za-z0-9])ssn(?:_no|_num|_number)?(?![A-Za-z0-9]))[^\n]{0,20}\b(\d{3}-\d{2}-\d{4})\b")
CARD_CONTEXT_RE = re.compile(r"(?i:(?<![A-Za-z0-9])(?:card|cc|credit_card|pan_card)(?:_no|_num|_number)?(?![A-Za-z0-9]))[^\n]{0,20}\b((?:\d[ -]?){13,16})\b")


def _passes_luhn(digits_raw: str) -> bool:
    digits = [int(c) for c in digits_raw if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _load_ignore_tokens(target_dir: Path) -> List[str]:
    ignore_file = target_dir / ".tirscr-ignore"
    if not ignore_file.exists():
        return []
    tokens: List[str] = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = raw.strip()
        if s and not s.startswith("#"):
            tokens.append(s)
    return tokens


def _is_suppressed(finding: Finding, ignore_tokens: List[str]) -> bool:
    if not ignore_tokens:
        return False
    haystack = f"{finding.affected_file}|{finding.rule_id or ''}|{finding.vulnerability_name}|{finding.code_snippet}"
    return any(tok in haystack for tok in ignore_tokens)


def extract_code_context(file_path: Path, line_no: int, context_lines: int = 2) -> str:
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
    """Coordinates Opengrep v2, Gitleaks, OSV-Scanner v2 (+KEV/EPSS), Checkov, Mobile, CI/CD, AI/LLM, PII, SBOM/SPDX/VEX."""

    def __init__(self, rules_dir: Path | None = None, db_cache_dir: Path | None = None) -> None:
        self.rules_dir = rules_dir or settings.rules_dir
        self.db_cache_dir = db_cache_dir or settings.db_cache_dir

    def check_installed_engines(self) -> dict:
        return {
            "opengrep": shutil.which("opengrep") is not None,
            "semgrep": shutil.which("semgrep") is not None,
            "gitleaks": shutil.which("gitleaks") is not None,
            "osv-scanner": shutil.which("osv-scanner") is not None,
            "checkov": shutil.which("checkov") is not None,
        }

    def build_sast_command(self, engine_bin: str, target_dir: Path, opts: ScanOptions) -> List[str]:
        cmd = [
            engine_bin,
            "scan",
            "--config", str(self.rules_dir),
            "--json",
            "--metrics=off",
            "--no-git-ignore",
            "--timeout", "30",
        ]
        for exc in opts.extra_excludes:
            cmd.extend(["--exclude", exc])
        if engine_bin == "opengrep":
            if opts.enable_taint_intrafile:
                cmd.append("--taint-intrafile")
            if opts.enable_interfile:
                cmd.append("--enable-interfile")
        if opts.offline_mode:
            cmd.append("--disable-version-check")
        cmd.append(str(target_dir))
        return cmd

    def build_gitleaks_command(self, target_dir: Path, report_file: Path, scan_git_history: bool = True) -> List[str]:
        has_git = (target_dir / ".git").exists()
        cmd = [
            "gitleaks",
            "detect",
            "--source", str(target_dir),
            "--report-format", "json",
            "--report-path", str(report_file),
            "--exit-code", "0",
        ]
        if not (has_git and scan_git_history):
            cmd.insert(2, "--no-git")
        return cmd

    def build_osv_command_and_env(
        self,
        target_dir: Path,
        offline_mode: bool,
        check_licenses: bool = False,
    ) -> Tuple[List[str], Dict[str, str]]:
        cmd = ["osv-scanner", "scan", "source", "--recursive", "--format=json"]
        env = os.environ.copy()
        if check_licenses:
            cmd.append("--licenses")
        if offline_mode:
            cmd.append("--offline")
            osv_cache = str((self.db_cache_dir / "osv").resolve())
            env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = osv_cache
            env["OSV_SCALIBR_LOCAL_DB_CACHE_DIRECTORY"] = osv_cache
        cmd.append(str(target_dir))
        return cmd, env

    def run_scan(self, target_dir: Path, options: ScanOptions | None = None) -> dict:
        opts = options or ScanOptions()
        extra_exc_set: Set[str] = {e.strip() for e in opts.extra_excludes if e.strip()}
        inventory: ProjectInventory = analyze_project(target_dir, extra_excludes=extra_exc_set)
        sbom = generate_cyclonedx_sbom(target_dir, project_name=inventory.project_name, extra_excludes=extra_exc_set)
        spdx = generate_spdx_sbom(sbom, project_name=inventory.project_name)
        license_compliance = analyze_license_compliance(sbom)
        attack_surface = extract_attack_surface(target_dir)

        raw_findings: List[Finding] = []
        engine_logs: List[str] = []

        if opts.enable_sast:
            sast_findings, log = self._run_sast(target_dir, opts)
            raw_findings.extend(sast_findings)
            engine_logs.append(log)

        if opts.enable_secrets:
            sec_findings, log = self._run_secrets_scan(target_dir, opts, extra_exc_set)
            raw_findings.extend(sec_findings)
            engine_logs.append(log)

        if opts.enable_sca:
            sca_findings, log = self._run_osv(target_dir, opts)
            raw_findings.extend(sca_findings)
            engine_logs.append(log)

        if opts.enable_iac:
            iac_findings, log = self._run_checkov(target_dir, opts)
            raw_findings.extend(iac_findings)
            engine_logs.append(log)

        if opts.enable_mobile:
            mob_findings = MobileAnalyzer().scan(target_dir)
            raw_findings.extend(mob_findings)
            engine_logs.append(f"mobile analyzer completed with {len(mob_findings)} finding(s).")

        if opts.enable_cicd_ai:
            cicd_ai_findings = CicdAiAnalyzer().scan(target_dir)
            raw_findings.extend(cicd_ai_findings)
            engine_logs.append(f"ci/cd & ai-llm analyzer completed with {len(cicd_ai_findings)} finding(s).")

        # Apply extra_excludes and .tirscr-ignore suppressions across all engines
        ignore_tokens = _load_ignore_tokens(target_dir)
        filtered_raw: List[Finding] = []
        suppressed_count = 0
        for f in raw_findings:
            parts = set(Path(f.affected_file).parts)
            if extra_exc_set and (parts & extra_exc_set):
                continue
            if _is_suppressed(f, ignore_tokens):
                suppressed_count += 1
                continue
            filtered_raw.append(f)

        if suppressed_count:
            engine_logs.append(f"suppressed {suppressed_count} finding(s) via .tirscr-ignore allowlist.")

        findings, correlation_stats = correlate_and_deduplicate(filtered_raw)

        serialized_findings = []
        for f in findings:
            f.compliance = map_cwe_to_compliance(f.cwe)
            serialized_findings.append(f.model_dump())

        compliance_summary = summarize_compliance(serialized_findings)
        vex = generate_cyclonedx_vex(sbom, serialized_findings, project_name=inventory.project_name)

        return {
            "project": inventory.__dict__,
            "offline_mode": opts.offline_mode,
            "db_metadata": settings.load_db_metadata(),
            "engines_available": self.check_installed_engines(),
            "engine_logs": engine_logs,
            "correlation": correlation_stats,
            "suppressed_count": suppressed_count,
            "dependencies_count": len(sbom.get("components", [])),
            "sbom": sbom,
            "spdx": spdx,
            "vex": vex,
            "license_compliance": license_compliance,
            "attack_surface": attack_surface,
            "compliance_summary": compliance_summary,
            "findings": serialized_findings,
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
            commit_sha = item.get("Commit", "")
            commit_note = f" (commit {commit_sha[:8]})" if commit_sha else ""
            findings.append(
                Finding(
                    finding_id=f"TIR-GL-{idx:04d}",
                    vulnerability_name=f"Exposed Secret: {item.get('Description', rule_id)}{commit_note}",
                    severity=Severity.HIGH,
                    cwe="CWE-798",
                    owasp_mapping="A02:2021 - Cryptographic Failures",
                    affected_file=_rel_path(str(item.get("File", "unknown")), target_dir),
                    line_start=int(item.get("StartLine", 1)),
                    line_end=int(item.get("EndLine", item.get("StartLine", 1))),
                    code_snippet=masked_snippet.strip(),
                    description=f"Gitleaks detected exposed credential matching rule '{rule_id}'{commit_note}.",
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
    def parse_osv_json(
        raw_json: str,
        target_dir: Path,
        intel_index: ThreatIntelIndex | None = None,
    ) -> List[Finding]:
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

                    severity = _cvss_to_severity(score_val, sev_label)
                    intel_tags: List[str] = []
                    if intel_index is not None and primary_ref.startswith("CVE-"):
                        intel = intel_index.enrich_cve(primary_ref)
                        if intel["in_kev"]:
                            severity = Severity.CRITICAL
                            intel_tags.append(f"CISA KEV (Actively Exploited, due {intel['kev_due_date']})")
                        if intel["epss_score"] is not None:
                            pct = intel["epss_percentile"] or 0.0
                            intel_tags.append(f"EPSS={intel['epss_score']:.2f} ({pct * 100:.0f}th pct)")
                            if intel["epss_score"] >= 0.50:
                                severity = Severity.CRITICAL

                    intel_suffix = f" [{' | '.join(intel_tags)}]" if intel_tags else ""
                    fix_text = (
                        f"Upgrade {pkg_name} to version {', '.join(sorted(set(fixed_versions)))} or later."
                        if fixed_versions
                        else f"Upgrade {pkg_name} to a patched release or replace with a maintained alternative."
                    )

                    base_desc = vuln.get("summary") or vuln.get("details", f"Known vulnerability {primary_ref} in {pkg_name}.")
                    impact_text = (
                        "Exploitation of third-party library weaknesses can compromise application confidentiality, integrity, or availability."
                        + (f" Prioritized via threat intelligence: {'; '.join(intel_tags)}." if intel_tags else "")
                    )

                    findings.append(
                        Finding(
                            finding_id=f"TIR-SCA-{counter:04d}",
                            vulnerability_name=f"Vulnerable Dependency: {pkg_name}@{pkg_ver} ({primary_ref}){intel_suffix}",
                            severity=severity,
                            cwe="CWE-1395",
                            owasp_mapping="A06:2021 - Vulnerable and Outdated Components",
                            affected_file=manifest_path,
                            line_start=1,
                            line_end=1,
                            code_snippet=f"{ecosystem} package {pkg_name}=={pkg_ver} ({primary_ref}){intel_suffix}",
                            description=f"{base_desc}{intel_suffix}",
                            impact=impact_text,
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

    def _run_sast(self, target_dir: Path, opts: ScanOptions) -> Tuple[List[Finding], str]:
        builtin_findings = BuiltinSastAnalyzer().scan(target_dir)

        engine_bin = "opengrep" if shutil.which("opengrep") else ("semgrep" if shutil.which("semgrep") else None)
        if not engine_bin:
            return (
                builtin_findings,
                f"opengrep/semgrep unavailable; TIRscr built-in AST/SAST completed with {len(builtin_findings)} finding(s).",
            )

        cmd = self.build_sast_command(engine_bin, target_dir, opts)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=opts.engine_timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return (
                builtin_findings,
                f"{engine_bin} timed out after {opts.engine_timeout_seconds}s; kept {len(builtin_findings)} built-in finding(s).",
            )

        ext_findings: List[Finding] = []
        engine_label = "Opengrep" if engine_bin == "opengrep" else "Semgrep"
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
                    ext_findings.append(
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
                            source_engine=engine_label,
                            rule_id=item.get("check_id"),
                        )
                    )
            except json.JSONDecodeError:
                return builtin_findings, f"{engine_bin} returned non-JSON output; kept {len(builtin_findings)} built-in finding(s)."

        combined = ext_findings + builtin_findings
        return combined, f"{engine_label} ({len(ext_findings)}) + TIRscr-AST ({len(builtin_findings)}) completed."

    def _run_secrets_scan(
        self,
        target_dir: Path,
        opts: ScanOptions,
        extra_excludes: Set[str],
    ) -> Tuple[List[Finding], str]:
        findings: List[Finding] = []
        gitleaks_used = False
        excludes = DEFAULT_EXCLUDED_DIRS | extra_excludes

        if shutil.which("gitleaks"):
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
                report_file = Path(tf.name)
            try:
                cmd = self.build_gitleaks_command(target_dir, report_file, scan_git_history=opts.scan_git_history)
                subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=opts.engine_timeout_seconds,
                )
                if report_file.exists():
                    findings.extend(self.parse_gitleaks_json(report_file.read_text(encoding="utf-8", errors="ignore"), target_dir))
                    gitleaks_used = True
            except subprocess.TimeoutExpired:
                pass
            finally:
                report_file.unlink(missing_ok=True)

        counter = 0
        for path in target_dir.rglob("*"):
            if any(part in excludes for part in path.parts) or not path.is_file() or path.name == ".tirscr-ignore":
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            rel = _rel_path(str(path), target_dir)

            for line_no, line in enumerate(lines, start=1):
                if not gitleaks_used:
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
                                    affected_file=rel,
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

                if opts.enable_pii:
                    pii_checks = [
                        ("Sensitive Personal Data in Code/Test Data (PAN)", PAN_CONTEXT_RE, "tirscr.pii.pan"),
                        ("Sensitive Personal Data in Code/Test Data (Aadhaar)", AADHAAR_CONTEXT_RE, "tirscr.pii.aadhaar"),
                        ("Sensitive Personal Data in Code/Test Data (SSN)", SSN_CONTEXT_RE, "tirscr.pii.ssn"),
                    ]
                    for pii_title, pii_re, pii_rule in pii_checks:
                        pm = pii_re.search(line)
                        if pm:
                            counter += 1
                            raw_val = pm.group(1)
                            masked_line = line.replace(raw_val, mask_secret(raw_val, 2, 2))
                            findings.append(
                                Finding(
                                    finding_id=f"TIR-PII-{counter:04d}",
                                    vulnerability_name=pii_title,
                                    severity=Severity.MEDIUM,
                                    cwe="CWE-359",
                                    owasp_mapping="A02:2021 - Cryptographic Failures",
                                    affected_file=rel,
                                    line_start=line_no,
                                    line_end=line_no,
                                    code_snippet=masked_line.strip(),
                                    description=f"Hardcoded personal identifier detected in source or test fixtures ({pii_title}).",
                                    impact="Exposure of regulated personal data violates DPDP Act 2025 / privacy obligations.",
                                    attack_scenario="Repository disclosure leaks real customer/employee identifiers.",
                                    recommendation="Replace with synthetic anonymized mock data and purge real PII from source control.",
                                    confidence=Confidence.MEDIUM,
                                    source_engine="TIRscr-PII",
                                    rule_id=pii_rule,
                                    is_secret=True,
                                )
                            )

                    cm = CARD_CONTEXT_RE.search(line)
                    if cm and _passes_luhn(cm.group(1)):
                        counter += 1
                        raw_card = cm.group(1)
                        masked_line = line.replace(raw_card, mask_secret(raw_card, 4, 4))
                        findings.append(
                            Finding(
                                finding_id=f"TIR-PII-{counter:04d}",
                                vulnerability_name="Sensitive Payment Card Number in Code/Test Data",
                                severity=Severity.HIGH,
                                cwe="CWE-359",
                                owasp_mapping="A02:2021 - Cryptographic Failures",
                                affected_file=rel,
                                line_start=line_no,
                                line_end=line_no,
                                code_snippet=masked_line.strip(),
                                description="Luhn-valid payment card number detected in source code or test data.",
                                impact="PCI DSS v4.0 non-compliance and exposure of sensitive cardholder data.",
                                attack_scenario="Unauthorized access to code or logs exposes primary account numbers.",
                                recommendation="Remove cardholder data from source code and use tokenized test fixtures only.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-PII",
                                rule_id="tirscr.pii.payment-card",
                                is_secret=True,
                            )
                        )

        mode_str = "git-history" if ((target_dir / ".git").exists() and opts.scan_git_history) else "filesystem"
        engine_label = f"gitleaks ({mode_str})" if gitleaks_used else "TIRscr-Secrets/PII"
        return findings, f"{engine_label} completed with {len(findings)} finding(s)."

    def _run_osv(self, target_dir: Path, opts: ScanOptions) -> Tuple[List[Finding], str]:
        if not shutil.which("osv-scanner"):
            return [], "osv-scanner not installed; skipped SCA dependency scan."
        cmd, env = self.build_osv_command_and_env(target_dir, opts.offline_mode, check_licenses=opts.check_licenses)
        try:
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, timeout=opts.engine_timeout_seconds)
        except subprocess.TimeoutExpired:
            return [], f"osv-scanner timed out after {opts.engine_timeout_seconds}s."
        intel_index = ThreatIntelIndex(self.db_cache_dir / "intel")
        findings = self.parse_osv_json(proc.stdout, target_dir, intel_index=intel_index)
        return findings, f"osv-scanner v2 completed with {len(findings)} finding(s) (offline={opts.offline_mode})."

    def _run_checkov(self, target_dir: Path, opts: ScanOptions) -> Tuple[List[Finding], str]:
        if not shutil.which("checkov"):
            return [], "checkov not installed; skipped IaC configuration scan."
        cmd = ["checkov", "-d", str(target_dir), "-o", "json", "--quiet"]
        if opts.offline_mode:
            cmd.append("--skip-download")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=opts.engine_timeout_seconds)
        except subprocess.TimeoutExpired:
            return [], f"checkov timed out after {opts.engine_timeout_seconds}s."
        findings = self.parse_checkov_json(proc.stdout, target_dir)
        return findings, f"checkov completed with {len(findings)} finding(s) (offline={opts.offline_mode})."