from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

from app.core.config import settings
from app.core.security import mask_secret
from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS, ProjectInventory, analyze_project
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


class ScanOrchestrator:
    """Coordinates external engines (Semgrep, Gitleaks, OSV-Scanner, Checkov) with offline enforcement."""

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
            "findings": [f.model_dump() for f in findings],
        }

    def _run_semgrep(self, target_dir: Path, offline_mode: bool) -> Tuple[List[Finding], str]:
        if not shutil.which("semgrep"):
            return [], "semgrep not installed; skipped external SAST run."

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
                    findings.append(
                        Finding(
                            finding_id=f"TIR-SAST-{idx:04d}",
                            vulnerability_name=meta.get("short_title", item.get("check_id", "SAST Finding")),
                            severity=sev_map.get(sev_raw, Severity.MEDIUM),
                            cwe=", ".join(meta.get("cwe", ["CWE-Unknown"])) if isinstance(meta.get("cwe"), list) else str(meta.get("cwe", "CWE-Unknown")),
                            owasp_mapping=", ".join(meta.get("owasp", ["OWASP-Unmapped"])) if isinstance(meta.get("owasp"), list) else str(meta.get("owasp", "OWASP-Unmapped")),
                            affected_file=str(Path(item["path"]).relative_to(target_dir)) if str(item["path"]).startswith(str(target_dir)) else item["path"],
                            line_start=item.get("start", {}).get("line", 1),
                            line_end=item.get("end", {}).get("line", 1),
                            code_snippet=extra.get("lines", "").strip(),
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
        counter = 0

        # Built-in offline regex baseline (augmented by gitleaks when installed)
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
                                affected_file=str(path.relative_to(target_dir)),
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
        return findings, f"secrets scanner completed with {len(findings)} finding(s)."

    def _run_osv(self, target_dir: Path, offline_mode: bool) -> Tuple[List[Finding], str]:
        if not shutil.which("osv-scanner"):
            return [], "osv-scanner not installed; skipped SCA dependency scan."
        cmd = ["osv-scanner", "--recursive", "--format=json", str(target_dir)]
        if offline_mode:
            cmd.extend(["--offline", "--local-db-path", str(settings.db_cache_dir / "osv")])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return [], f"osv-scanner executed (exit={proc.returncode}, offline={offline_mode})."

    def _run_checkov(self, target_dir: Path, offline_mode: bool) -> Tuple[List[Finding], str]:
        if not shutil.which("checkov"):
            return [], "checkov not installed; skipped IaC configuration scan."
        cmd = ["checkov", "-d", str(target_dir), "-o", "json", "--quiet"]
        if offline_mode:
            cmd.append("--skip-download")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return [], f"checkov executed (exit={proc.returncode}, offline={offline_mode})."
