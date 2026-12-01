from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List

CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

CWE_COMPLIANCE_MAP: Dict[str, Dict[str, List[str]]] = {
    "CWE-89": {
        "owasp_asvs": ["V5.3.4 - Parameterized Queries", "V5.3.5 - Injection Prevention"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Injection Attacks"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_2025": ["Sec 8(5) / Rule 6 - Reasonable Security Safeguards against Data Breach"],
        "rbi_dpsc": ["Para 11 - Application Security Controls & Input Validation"],
    },
    "CWE-78": {
        "owasp_asvs": ["V5.3.8 - OS Command Injection Defense"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Injection Attacks"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_2025": ["Sec 8(5) - Prevent Unauthorized Access to Personal Data"],
        "rbi_dpsc": ["Para 11 - Secure Coding & Server Hardening"],
    },
    "CWE-79": {
        "owasp_asvs": ["V5.3.3 - Context-Aware Output Encoding"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Cross-Site Scripting (XSS)"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_2025": ["Sec 8(5) - Protect Session & Personal Data"],
        "rbi_dpsc": ["Para 12 - Web Application Security Controls"],
    },
    "CWE-95": {
        "owasp_asvs": ["V5.2.4 - Avoid Dynamic Code Evaluation"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Code Injection"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_2025": ["Sec 8(5) - Reasonable Security Safeguards"],
        "rbi_dpsc": ["Para 11 - Secure Application Coding"],
    },
    "CWE-502": {
        "owasp_asvs": ["V5.5.3 - Safe Deserialization"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Insecure Deserialization"],
        "iso_27001_2022": ["A.8.28 - Secure Coding", "A.8.25 - Secure SDLC"],
        "dpdp_2025": ["Sec 8(5) - Reasonable Security Safeguards"],
        "rbi_dpsc": ["Para 11 - Secure API & Serialization Handling"],
    },
    "CWE-798": {
        "owasp_asvs": ["V2.10.4 - No Hardcoded Passwords/Secrets", "V6.4.1 - Secrets Management"],
        "owasp_masvs": ["MASVS-STORAGE-2 - No Hardcoded Sensitive Credentials"],
        "pci_dss_4": ["Req 3.6.1 - Key Management", "Req 8.3.2 - Strong Authentication"],
        "iso_27001_2022": ["A.5.17 - Authentication Information", "A.8.24 - Cryptography"],
        "dpdp_2025": ["Rule 6(1)(b) - Access Control & Credential Protection"],
        "rbi_dpsc": ["Para 10 - Credential & Key Protection"],
    },
    "CWE-321": {
        "owasp_asvs": ["V6.4.1 - Secret/Key Management"],
        "owasp_masvs": ["MASVS-CRYPTO-2 - Proper Key Management"],
        "pci_dss_4": ["Req 3.6.1 - Cryptographic Key Storage"],
        "iso_27001_2022": ["A.8.24 - Use of Cryptography"],
        "dpdp_2025": ["Rule 6(1)(a) - Encryption & Key Safeguards"],
        "rbi_dpsc": ["Para 10 - Cryptographic Key Management"],
    },
    "CWE-328": {
        "owasp_asvs": ["V6.2.2 - Industry-Approved Cryptographic Algorithms"],
        "owasp_masvs": ["MASVS-CRYPTO-1 - Strong Cryptography"],
        "pci_dss_4": ["Req 3.5.1 - Strong Cryptography for Stored Data"],
        "iso_27001_2022": ["A.8.24 - Use of Cryptography"],
        "dpdp_2025": ["Rule 6(1)(a) - Appropriate Encryption / Obfuscation"],
        "rbi_dpsc": ["Para 10 - Approved Cryptographic Standards"],
    },
    "CWE-295": {
        "owasp_asvs": ["V9.2.1 - TLS Certificate Validation"],
        "owasp_masvs": ["MASVS-NETWORK-1 - Secure TLS & Certificate Validation"],
        "pci_dss_4": ["Req 4.2.1 - Strong Cryptography & Valid Certificates in Transit"],
        "iso_27001_2022": ["A.8.20 - Network Security", "A.8.24 - Cryptography"],
        "dpdp_2025": ["Rule 6(1)(a) - Protection of Personal Data in Transit"],
        "rbi_dpsc": ["Para 13 - Secure Communication Channels (TLS)"],
    },
    "CWE-319": {
        "owasp_asvs": ["V9.1.1 - Encrypted Data Transmission"],
        "owasp_masvs": ["MASVS-NETWORK-1 - Enforce Encrypted Transport (No Cleartext)"],
        "pci_dss_4": ["Req 4.2.1 - Encrypt Transmission over Open Networks"],
        "iso_27001_2022": ["A.8.24 - Use of Cryptography"],
        "dpdp_2025": ["Rule 6(1)(a) - Encryption of Personal Data in Transit"],
        "rbi_dpsc": ["Para 13 - End-to-End Encryption for Payment Apps"],
    },
    "CWE-489": {
        "owasp_asvs": ["V14.3.3 - Disable Debug Modes in Production"],
        "owasp_masvs": ["MASVS-RESILIENCE-2 - Disable Debuggable Flag in Release Builds"],
        "pci_dss_4": ["Req 6.5.4 - Remove Debug & Test Code before Production"],
        "iso_27001_2022": ["A.8.9 - Configuration Management", "A.8.31 - Separation of Environments"],
        "dpdp_2025": ["Sec 8(5) - Prevent Accidental Disclosure"],
        "rbi_dpsc": ["Para 14 - Hardened Mobile & Web Release Builds"],
    },
    "CWE-530": {
        "owasp_asvs": ["V8.2.1 - Sensitive Client-Side Data Protection"],
        "owasp_masvs": ["MASVS-STORAGE-2 - Prevent Sensitive Data Leakage via OS Backups"],
        "pci_dss_4": ["Req 3.3.1 - Do Not Retain Unprotected Sensitive Data"],
        "iso_27001_2022": ["A.8.12 - Data Leakage Prevention"],
        "dpdp_2025": ["Rule 6(1)(a) - Prevent Unauthorized Personal Data Extraction"],
        "rbi_dpsc": ["Para 14 - Mobile Application Local Storage Hardening"],
    },
    "CWE-926": {
        "owasp_asvs": ["V4.1.1 - Enforce Access Control on Exposed Interfaces"],
        "owasp_masvs": ["MASVS-PLATFORM-1 - Restrict Exported Android IPC Components"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Broken Access Control"],
        "iso_27001_2022": ["A.8.3 - Information Access Restriction"],
        "dpdp_2025": ["Rule 6(1)(b) - Access Control Safeguards"],
        "rbi_dpsc": ["Para 14 - Mobile IPC & Permission Hardening"],
    },
    "CWE-611": {
        "owasp_asvs": ["V5.5.2 - Disable XML External Entities (XXE)"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Injection & Parser Attacks"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_2025": ["Sec 8(5) - Reasonable Security Safeguards"],
        "rbi_dpsc": ["Para 11 - Secure XML/API Processing"],
    },
    "CWE-942": {
        "owasp_asvs": ["V14.5.3 - Strict CORS Origin Policy"],
        "pci_dss_4": ["Req 6.4.1 - Web Application Configuration Security"],
        "iso_27001_2022": ["A.8.9 - Configuration Management"],
        "dpdp_2025": ["Sec 8(5) - Prevent Cross-Origin Data Leakage"],
        "rbi_dpsc": ["Para 12 - Web & API Access Controls"],
    },
    "CWE-1395": {
        "owasp_asvs": ["V14.2.1 - Maintain Updated Third-Party Components"],
        "pci_dss_4": ["Req 6.3.2 - Maintain Software Inventory & Patch Vulnerabilities"],
        "iso_27001_2022": ["A.8.8 - Management of Technical Vulnerabilities"],
        "dpdp_2025": ["Rule 6(1)(e) - Vulnerability Remediation Safeguards"],
        "rbi_dpsc": ["Para 15 - Third-Party Component & Patch Management"],
    },
    "CWE-16": {
        "owasp_asvs": ["V14.1.1 - Hardened Build & Infrastructure Configuration"],
        "pci_dss_4": ["Req 2.2.1 - System Configuration Standards"],
        "iso_27001_2022": ["A.8.9 - Configuration Management"],
        "dpdp_2025": ["Sec 8(5) - Infrastructure Security Safeguards"],
        "rbi_dpsc": ["Para 9 - Secure Infrastructure Configuration"],
    },
    "CWE-918": {
        "owasp_asvs": ["V12.6.1 - SSRF Allowlist Protection"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Server-Side Request Forgery"],
        "iso_27001_2022": ["A.8.20 - Network Security", "A.8.28 - Secure Coding"],
        "dpdp_2025": ["Sec 8(5) - Protect Internal Data Stores"],
        "rbi_dpsc": ["Para 11 - Network & Outbound Request Filtering"],
    },
}

DEFAULT_COMPLIANCE: Dict[str, List[str]] = {
    "owasp_asvs": ["V1.1 - Secure Software Development Lifecycle"],
    "pci_dss_4": ["Req 6.2.4 - Secure Coding Practices"],
    "iso_27001_2022": ["A.8.28 - Secure Coding"],
    "dpdp_2025": ["Sec 8(5) - Reasonable Security Safeguards"],
    "rbi_dpsc": ["Para 11 - Application Security Controls"],
}


def map_cwe_to_compliance(cwe_field: str) -> Dict[str, List[str]]:
    codes = [m.group(0).upper() for m in CWE_RE.finditer(cwe_field or "")]
    merged: Dict[str, set[str]] = defaultdict(set)

    for code in codes:
        mapping = CWE_COMPLIANCE_MAP.get(code)
        if mapping:
            for std, controls in mapping.items():
                merged[std].update(controls)

    if not merged:
        return {k: list(v) for k, v in DEFAULT_COMPLIANCE.items()}

    return {std: sorted(ctrls) for std, ctrls in merged.items()}


def summarize_compliance(findings: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate impacted regulatory controls across all non-false-positive findings."""
    framework_controls: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    total_mapped = 0

    for f in findings:
        if f.get("validation_status") == "False Positive":
            continue
        comp = f.get("compliance") or map_cwe_to_compliance(str(f.get("cwe", "")))
        total_mapped += 1
        for std, ctrls in comp.items():
            for ctrl in ctrls:
                framework_controls[std][ctrl] += 1

    return {
        "mapped_findings_count": total_mapped,
        "frameworks": {
            std: [
                {"control": ctrl, "finding_count": cnt}
                for ctrl, cnt in sorted(ctrls.items(), key=lambda kv: (-kv[1], kv[0]))
            ]
            for std, ctrls in sorted(framework_controls.items())
        },
    }