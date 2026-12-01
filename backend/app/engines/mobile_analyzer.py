from __future__ import annotations

import plistlib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List

from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS
from app.schemas.finding import Confidence, Finding, Severity

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class MobileAnalyzer:
    """Static security analyzer for AndroidManifest.xml and iOS Info.plist (SOW Section 3.3)."""

    def scan(self, target_dir: Path) -> List[Finding]:
        findings: List[Finding] = []
        counter = 0

        for path in sorted(target_dir.rglob("*")):
            if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts) or not path.is_file():
                continue

            rel = str(path.relative_to(target_dir)).replace("\\", "/")

            if path.name == "AndroidManifest.xml":
                for f in self._scan_android_manifest(path, rel):
                    counter += 1
                    f.finding_id = f"TIR-MOB-{counter:04d}"
                    findings.append(f)

            elif path.name == "Info.plist":
                for f in self._scan_ios_plist(path, rel):
                    counter += 1
                    f.finding_id = f"TIR-MOB-{counter:04d}"
                    findings.append(f)

        return findings

    def _scan_android_manifest(self, path: Path, rel: str) -> List[Finding]:
        results: List[Finding] = []
        try:
            raw_text = path.read_text(encoding="utf-8", errors="ignore")
            root = ET.fromstring(raw_text)
        except (OSError, ET.ParseError):
            return results

        app_el = root.find("application")
        if app_el is None:
            return results

        def _find_line(token: str) -> int:
            for i, line in enumerate(raw_text.splitlines(), start=1):
                if token in line:
                    return i
            return 1

        # 1. android:debuggable="true"
        if app_el.attrib.get(f"{ANDROID_NS}debuggable", "").lower() == "true":
            ln = _find_line("debuggable")
            results.append(
                Finding(
                    finding_id="TIR-MOB-TMP",
                    vulnerability_name="Android Application Debuggable in Manifest",
                    severity=Severity.HIGH,
                    cwe="CWE-489",
                    owasp_mapping="M7:2024 - Insufficient Binary Protections",
                    affected_file=rel,
                    line_start=ln,
                    line_end=ln,
                    code_snippet='android:debuggable="true"',
                    description="AndroidManifest.xml sets android:debuggable=\"true\", allowing arbitrary debugger attachment via ADB.",
                    impact="Attackers with physical/ADB access can dump app memory, bypass logic, and extract sensitive data.",
                    attack_scenario="Attacker attaches jdb/Frida to the production app via ADB without root access.",
                    recommendation='Remove android:debuggable="true" or enforce false in release build variants.',
                    confidence=Confidence.HIGH,
                    source_engine="TIRscr-Mobile",
                    rule_id="tirscr.android.manifest.debuggable",
                )
            )

        # 2. android:allowBackup="true"
        if app_el.attrib.get(f"{ANDROID_NS}allowBackup", "").lower() == "true":
            ln = _find_line("allowBackup")
            results.append(
                Finding(
                    finding_id="TIR-MOB-TMP",
                    vulnerability_name="Android ADB Backup Enabled (allowBackup=true)",
                    severity=Severity.MEDIUM,
                    cwe="CWE-530",
                    owasp_mapping="M9:2024 - Insecure Data Storage",
                    affected_file=rel,
                    line_start=ln,
                    line_end=ln,
                    code_snippet='android:allowBackup="true"',
                    description="android:allowBackup=\"true\" allows local application data and tokens to be backed up and extracted.",
                    impact="Extraction of SharedPreferences, SQLite databases, and cached user PII/session tokens.",
                    attack_scenario="Attacker extracts app data via backup utilities over USB debugging.",
                    recommendation='Set android:allowBackup="false" and configure strict fullBackupContent rules.',
                    confidence=Confidence.HIGH,
                    source_engine="TIRscr-Mobile",
                    rule_id="tirscr.android.manifest.allow-backup",
                )
            )

        # 3. android:usesCleartextTraffic="true"
        if app_el.attrib.get(f"{ANDROID_NS}usesCleartextTraffic", "").lower() == "true":
            ln = _find_line("usesCleartextTraffic")
            results.append(
                Finding(
                    finding_id="TIR-MOB-TMP",
                    vulnerability_name="Android Cleartext HTTP Traffic Permitted",
                    severity=Severity.HIGH,
                    cwe="CWE-319",
                    owasp_mapping="M5:2024 - Insecure Communication",
                    affected_file=rel,
                    line_start=ln,
                    line_end=ln,
                    code_snippet='android:usesCleartextTraffic="true"',
                    description="Application permits unencrypted HTTP network traffic.",
                    impact="Credentials, API tokens, and personal data can be intercepted or altered on untrusted networks.",
                    attack_scenario="Man-in-the-middle attacker on public Wi-Fi intercepts cleartext API requests.",
                    recommendation='Set android:usesCleartextTraffic="false" and enforce HTTPS via network_security_config.xml.',
                    confidence=Confidence.HIGH,
                    source_engine="TIRscr-Mobile",
                    rule_id="tirscr.android.manifest.cleartext-traffic",
                )
            )

        # 4. Exported components without android:permission (excluding MAIN launcher)
        for comp_tag in ("activity", "service", "receiver", "provider"):
            for comp in app_el.findall(comp_tag):
                exported = comp.attrib.get(f"{ANDROID_NS}exported", "").lower() == "true"
                has_perm = bool(comp.attrib.get(f"{ANDROID_NS}permission") or comp.attrib.get(f"{ANDROID_NS}readPermission"))
                comp_name = comp.attrib.get(f"{ANDROID_NS}name", f"unnamed-{comp_tag}")

                # Ignore standard launcher activity
                is_launcher = any(
                    act.attrib.get(f"{ANDROID_NS}name") == "android.intent.action.MAIN"
                    for act in comp.findall(".//action")
                )
                if exported and not has_perm and not is_launcher:
                    ln = _find_line(comp_name)
                    results.append(
                        Finding(
                            finding_id="TIR-MOB-TMP",
                            vulnerability_name=f"Unprotected Exported Android {comp_tag.title()} ({comp_name})",
                            severity=Severity.HIGH,
                            cwe="CWE-926",
                            owasp_mapping="M8:2024 - Security Misconfiguration",
                            affected_file=rel,
                            line_start=ln,
                            line_end=ln,
                            code_snippet=f'<{comp_tag} android:name="{comp_name}" android:exported="true" />',
                            description=f"Android {comp_tag} '{comp_name}' is exported without an enforcing android:permission.",
                            impact="Any third-party app installed on the device can invoke this component or read/write sensitive data.",
                            attack_scenario="A malicious app sends crafted Intents or ContentProvider queries to bypass authentication.",
                            recommendation='Set android:exported="false" or protect the component with a signature-level android:permission.',
                            confidence=Confidence.HIGH,
                            source_engine="TIRscr-Mobile",
                            rule_id=f"tirscr.android.manifest.exported-{comp_tag}",
                        )
                    )
        return results

    def _scan_ios_plist(self, path: Path, rel: str) -> List[Finding]:
        results: List[Finding] = []
        try:
            raw_bytes = path.read_bytes()
            data = plistlib.loads(raw_bytes)
        except Exception:
            return results

        if not isinstance(data, dict):
            return results

        raw_text = raw_bytes.decode("utf-8", errors="ignore")

        def _find_line(token: str) -> int:
            for i, line in enumerate(raw_text.splitlines(), start=1):
                if token in line:
                    return i
            return 1

        ats = data.get("NSAppTransportSecurity")
        if isinstance(ats, dict):
            if ats.get("NSAllowsArbitraryLoads") is True:
                ln = _find_line("NSAllowsArbitraryLoads")
                results.append(
                    Finding(
                        finding_id="TIR-MOB-TMP",
                        vulnerability_name="iOS App Transport Security Disabled (NSAllowsArbitraryLoads)",
                        severity=Severity.HIGH,
                        cwe="CWE-319",
                        owasp_mapping="M5:2024 - Insecure Communication",
                        affected_file=rel,
                        line_start=ln,
                        line_end=ln,
                        code_snippet="<key>NSAllowsArbitraryLoads</key><true/>",
                        description="Info.plist disables iOS App Transport Security globally, permitting cleartext HTTP and weak TLS.",
                        impact="Sensitive user traffic and API tokens are vulnerable to network interception.",
                        attack_scenario="Network attacker downgrades or intercepts unencrypted mobile traffic.",
                        recommendation="Set NSAllowsArbitraryLoads to false and enforce TLS 1.2+ across all endpoints.",
                        confidence=Confidence.HIGH,
                        source_engine="TIRscr-Mobile",
                        rule_id="tirscr.ios.plist.ats-disabled",
                    )
                )

            domains = ats.get("NSExceptionDomains")
            if isinstance(domains, dict):
                for domain, cfg in domains.items():
                    if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                        ln = _find_line(str(domain))
                        results.append(
                            Finding(
                                finding_id="TIR-MOB-TMP",
                                vulnerability_name=f"iOS ATS Insecure HTTP Exception ({domain})",
                                severity=Severity.MEDIUM,
                                cwe="CWE-319",
                                owasp_mapping="M5:2024 - Insecure Communication",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=f"NSExceptionDomains -> {domain}: NSExceptionAllowsInsecureHTTPLoads=true",
                                description=f"Info.plist allows cleartext HTTP connections to '{domain}'.",
                                impact="Traffic to this host is exposed to eavesdropping and tampering.",
                                attack_scenario="MITM attacker intercepts or modifies traffic destined for the exempted domain.",
                                recommendation=f"Migrate '{domain}' to HTTPS with valid certificates and remove the ATS exception.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-Mobile",
                                rule_id="tirscr.ios.plist.ats-domain-exception",
                            )
                        )
        return results