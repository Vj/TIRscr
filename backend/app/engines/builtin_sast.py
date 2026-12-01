from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import List, Tuple

from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS
from app.schemas.finding import Confidence, Finding, Severity


def _snippet(lines: List[str], line_no: int, radius: int = 2) -> str:
    start = max(1, line_no - radius)
    end = min(len(lines), line_no + radius)
    return "\n".join(f"{i:>4} | {lines[i - 1]}" for i in range(start, end + 1))


def _is_comment_line(line: str) -> bool:
    s = line.strip()
    return s.startswith(("//", "/*", "*", "#", "--"))


class _PythonAstVisitor(ast.NodeVisitor):
    """Structural AST analyzer for Python source files (avoids comment/string false positives)."""

    def __init__(self, rel_path: str, lines: List[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.issues: List[dict] = []

    def _add(
        self,
        node: ast.AST,
        *,
        rule_id: str,
        title: str,
        severity: Severity,
        cwe: str,
        owasp: str,
        desc: str,
        impact: str,
        scenario: str,
        remediation: str,
        confidence: Confidence = Confidence.HIGH,
    ) -> None:
        ln = getattr(node, "lineno", 1)
        end_ln = getattr(node, "end_lineno", ln) or ln
        self.issues.append(
            {
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "cwe": cwe,
                "owasp": owasp,
                "file": self.rel_path,
                "line_start": ln,
                "line_end": end_ln,
                "snippet": _snippet(self.lines, ln),
                "desc": desc,
                "impact": impact,
                "scenario": scenario,
                "remediation": remediation,
                "confidence": confidence,
            }
        )

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        func_name = ""
        attr_name = ""
        if isinstance(func, ast.Name):
            func_name = func.id
        elif isinstance(func, ast.Attribute):
            attr_name = func.attr
            if isinstance(func.value, ast.Name):
                func_name = f"{func.value.id}.{func.attr}"

        # 1. SQL Injection via dynamic query construction in .execute(...)
        if attr_name == "execute" and node.args:
            first_arg = node.args[0]
            if isinstance(first_arg, (ast.JoinedStr, ast.BinOp)):
                self._add(
                    node,
                    rule_id="tirscr.py.sqli.dynamic-execute",
                    title="SQL Injection (Dynamic Query in execute)",
                    severity=Severity.CRITICAL,
                    cwe="CWE-89",
                    owasp="A03:2021 - Injection",
                    desc="A dynamically formatted or concatenated string is passed directly into database execute().",
                    impact="Attackers may read, modify, or delete arbitrary database records.",
                    scenario="Untrusted HTTP parameters are interpolated into the SQL query string.",
                    remediation="Use parameterized queries with placeholders (?, %s) and bind tuples.",
                )

        # 2. OS Command Injection: subprocess.*(..., shell=True) or os.system(...)
        if func_name in {"os.system", "os.popen"}:
            self._add(
                node,
                rule_id="tirscr.py.cmdi.os-system",
                title="OS Command Injection (os.system)",
                severity=Severity.HIGH,
                cwe="CWE-78",
                owasp="A03:2021 - Injection",
                desc="Shell command execution via os.system/os.popen exposes the application to command injection.",
                impact="Arbitrary operating system command execution under the application service account.",
                scenario="Shell metacharacters in user input break out of the intended command.",
                remediation="Use subprocess.run with an argument list and shell=False.",
            )
        if func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        node,
                        rule_id="tirscr.py.cmdi.subprocess-shell-true",
                        title="OS Command Injection (subprocess shell=True)",
                        severity=Severity.HIGH,
                        cwe="CWE-78",
                        owasp="A03:2021 - Injection",
                        desc="Subprocess invocation with shell=True passes command strings through the system shell.",
                        impact="Remote code execution if untrusted input influences command arguments.",
                        scenario="An attacker supplies shell separators (;, &&, |) in an input parameter.",
                        remediation="Pass command and arguments as a list and set shell=False.",
                    )

        # 3. Dynamic Code Execution: eval / exec
        if func_name in {"eval", "exec"}:
            self._add(
                node,
                rule_id="tirscr.py.code-injection.eval-exec",
                title=f"Dynamic Code Execution ({func_name})",
                severity=Severity.CRITICAL,
                cwe="CWE-95",
                owasp="A03:2021 - Injection",
                desc=f"Use of {func_name}() executes arbitrary Python expressions at runtime.",
                impact="Full server compromise if untrusted data reaches the evaluated string.",
                scenario="Attacker injects Python payload into expression input.",
                remediation="Replace with ast.literal_eval() for data literals or safe dispatch tables.",
            )

        # 4. Insecure Deserialization: pickle.load/loads or yaml.load without SafeLoader
        if func_name in {"pickle.loads", "pickle.load"}:
            self._add(
                node,
                rule_id="tirscr.py.deserialization.pickle",
                title="Insecure Deserialization (pickle)",
                severity=Severity.CRITICAL,
                cwe="CWE-502",
                owasp="A08:2021 - Software and Data Integrity Failures",
                desc="pickle deserialization executes arbitrary object constructors during loading.",
                impact="Remote code execution when processing untrusted serialized payloads.",
                scenario="Attacker submits crafted pickle payload containing __reduce__ gadget.",
                remediation="Use JSON or MessagePack with strict schema validation.",
            )
        if func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader"
                and (
                    (isinstance(kw.value, ast.Attribute) and kw.value.attr == "SafeLoader")
                    or (isinstance(kw.value, ast.Name) and kw.value.id == "SafeLoader")
                )
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._add(
                    node,
                    rule_id="tirscr.py.deserialization.yaml-load",
                    title="Unsafe YAML Deserialization (yaml.load)",
                    severity=Severity.HIGH,
                    cwe="CWE-502",
                    owasp="A08:2021 - Software and Data Integrity Failures",
                    desc="yaml.load() without SafeLoader permits arbitrary Python object instantiation.",
                    impact="Remote code execution via malicious YAML tags.",
                    scenario="Attacker supplies a crafted YAML document with !!python/object tags.",
                    remediation="Use yaml.safe_load() instead of yaml.load().",
                )

        # 5. Weak Cryptography: MD5 / SHA-1
        if func_name in {"hashlib.md5", "hashlib.sha1"}:
            self._add(
                node,
                rule_id="tirscr.py.crypto.weak-hash",
                title=f"Weak Cryptographic Hash ({func_name})",
                severity=Severity.MEDIUM,
                cwe="CWE-328",
                owasp="A02:2021 - Cryptographic Failures",
                desc="MD5 and SHA-1 are cryptographically broken and vulnerable to collision attacks.",
                impact="Forged digests or offline credential cracking.",
                scenario="Attacker exploits weak hashing to crack password hashes or forge signatures.",
                remediation="Use SHA-256/SHA-3 for integrity and PBKDF2/Argon2/bcrypt for passwords.",
            )

        # 6. Flask / Server Debug Mode Enabled
        if attr_name == "run":
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        node,
                        rule_id="tirscr.py.config.debug-mode",
                        title="Debug Mode Enabled in Web Application",
                        severity=Severity.MEDIUM,
                        cwe="CWE-489",
                        owasp="A05:2021 - Security Misconfiguration",
                        desc="Running a web framework with debug=True exposes stack traces and interactive debuggers.",
                        impact="Information disclosure or remote code execution via Werkzeug debugger.",
                        scenario="Attacker triggers an unhandled exception to inspect source code and secrets.",
                        remediation="Disable debug mode in production and bind debug toggles to secure deployment configs.",
                    )

        # 7. Disabled TLS Certificate Validation
        if func_name in {"requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post"}:
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add(
                        node,
                        rule_id="tirscr.py.crypto.tls-verify-disabled",
                        title="TLS Certificate Verification Disabled",
                        severity=Severity.HIGH,
                        cwe="CWE-295",
                        owasp="A02:2021 - Cryptographic Failures",
                        desc="Outbound HTTPS request explicitly disables TLS certificate validation (verify=False).",
                        impact="Man-in-the-middle attackers can intercept or tamper with API traffic.",
                        scenario="Network attacker spoofs upstream API endpoint using a self-signed certificate.",
                        remediation="Remove verify=False and trust valid CA bundles.",
                    )

        self.generic_visit(node)


CONTEXT_RULES: dict[str, List[Tuple[str, str, Severity, str, str, re.Pattern, str]]] = {
    ".java": [
        (
            "tirscr.java.sqli.concat",
            "Java SQL Injection (String Concatenation)",
            Severity.CRITICAL,
            "CWE-89",
            "A03:2021 - Injection",
            re.compile(r"\bexecute(?:Query|Update)\s*\([^)]*\+"),
            "Use PreparedStatement with '?' parameter binding instead of concatenating SQL strings.",
        ),
        (
            "tirscr.java.cmdi.runtime-exec",
            "Java OS Command Injection (Runtime.exec)",
            Severity.HIGH,
            "CWE-78",
            "A03:2021 - Injection",
            re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
            "Replace Runtime.exec with ProcessBuilder using an allowlisted command array.",
        ),
        (
            "tirscr.java.deserialization.ois",
            "Insecure Java Deserialization (ObjectInputStream)",
            Severity.CRITICAL,
            "CWE-502",
            "A08:2021 - Software and Data Integrity Failures",
            re.compile(r"new\s+ObjectInputStream\s*\("),
            "Avoid Java native deserialization on untrusted streams; use JSON or ObjectInputFilter.",
        ),
        (
            "tirscr.java.crypto.weak-hash",
            "Weak Hash Algorithm (MD5/SHA-1)",
            Severity.MEDIUM,
            "CWE-328",
            "A02:2021 - Cryptographic Failures",
            re.compile(r'MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)'),
            "Migrate to SHA-256 or Argon2/PBKDF2 for password hashing.",
        ),
    ],
    ".js": [
        (
            "tirscr.js.xss.dom",
            "Cross-Site Scripting (DOM innerHTML / dangerouslySetInnerHTML)",
            Severity.HIGH,
            "CWE-79",
            "A03:2021 - Injection",
            re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML)"),
            "Use textContent or sanitize HTML via DOMPurify before rendering.",
        ),
        (
            "tirscr.js.code-injection.eval",
            "Dynamic Code Injection (eval / Function)",
            Severity.CRITICAL,
            "CWE-95",
            "A03:2021 - Injection",
            re.compile(r"(?:\beval\s*\(|new\s+Function\s*\()"),
            "Remove eval()/new Function() and use safe JSON parsing or static handlers.",
        ),
        (
            "tirscr.js.cmdi.child-process",
            "Node.js OS Command Injection (exec/execSync)",
            Severity.HIGH,
            "CWE-78",
            "A03:2021 - Injection",
            re.compile(r"\b(?:exec|execSync)\s*\([^)]*(?:req\.|user|\$\{|\+)"),
            "Use execFile/spawn with shell: false and strict input allowlisting.",
        ),
        (
            "tirscr.js.config.wildcard-cors",
            "Insecure CORS Wildcard Configuration",
            Severity.MEDIUM,
            "CWE-942",
            "A05:2021 - Security Misconfiguration",
            re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:=,]\s*['\"]\*['\"]"),
            "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
        ),
    ],
    ".php": [
        (
            "tirscr.php.cmdi.exec",
            "PHP OS Command Injection",
            Severity.CRITICAL,
            "CWE-78",
            "A03:2021 - Injection",
            re.compile(r"\b(?:system|shell_exec|exec|passthru)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)"),
            "Eliminate shell execution or enforce strict allowlists with escapeshellarg().",
        ),
        (
            "tirscr.php.sqli.query",
            "PHP SQL Injection (Unsanitized Request Input)",
            Severity.CRITICAL,
            "CWE-89",
            "A03:2021 - Injection",
            re.compile(r"(?:mysqli_query|->query)\s*\([^)]*\$_(?:GET|POST|REQUEST)"),
            "Use PDO prepared statements with bound parameters.",
        ),
        (
            "tirscr.php.xss.echo",
            "PHP Reflected Cross-Site Scripting (XSS)",
            Severity.HIGH,
            "CWE-79",
            "A03:2021 - Injection",
            re.compile(r"\becho\s+\$_(?:GET|POST|REQUEST)"),
            "Encode output with htmlspecialchars($val, ENT_QUOTES, 'UTF-8').",
        ),
        (
            "tirscr.php.deserialization.unserialize",
            "PHP Object Injection (unserialize)",
            Severity.CRITICAL,
            "CWE-502",
            "A08:2021 - Software and Data Integrity Failures",
            re.compile(r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
            "Use json_decode() instead of unserialize() on untrusted input.",
        ),
    ],
}
CONTEXT_RULES[".jsx"] = CONTEXT_RULES[".js"]
CONTEXT_RULES[".ts"] = CONTEXT_RULES[".js"]
CONTEXT_RULES[".tsx"] = CONTEXT_RULES[".js"]


class BuiltinSastAnalyzer:
    """Offline Phase 1 SAST engine (Python AST + Java/JS/TS/PHP contextual checks)."""

    def scan(self, target_dir: Path) -> List[Finding]:
        findings: List[Finding] = []
        counter = 0

        for path in sorted(target_dir.rglob("*")):
            if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts) or not path.is_file():
                continue

            ext = path.suffix.lower()
            rel = str(path.relative_to(target_dir)).replace("\\", "/")

            if ext == ".py":
                try:
                    src = path.read_text(encoding="utf-8", errors="ignore")
                    tree = ast.parse(src, filename=rel)
                except (OSError, SyntaxError):
                    continue
                visitor = _PythonAstVisitor(rel, src.splitlines())
                visitor.visit(tree)
                for issue in visitor.issues:
                    counter += 1
                    findings.append(
                        Finding(
                            finding_id=f"TIR-AST-{counter:04d}",
                            vulnerability_name=issue["title"],
                            severity=issue["severity"],
                            cwe=issue["cwe"],
                            owasp_mapping=issue["owasp"],
                            affected_file=issue["file"],
                            line_start=issue["line_start"],
                            line_end=issue["line_end"],
                            code_snippet=issue["snippet"],
                            description=issue["desc"],
                            impact=issue["impact"],
                            attack_scenario=issue["scenario"],
                            recommendation=issue["remediation"],
                            confidence=issue["confidence"],
                            source_engine="TIRscr-AST",
                            rule_id=issue["rule_id"],
                        )
                    )

            elif ext in CONTEXT_RULES:
                try:
                    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                full_text = "\n".join(lines)

                if ext == ".java" and "DocumentBuilderFactory.newInstance()" in full_text and "disallow-doctype-decl" not in full_text:
                    ln = next((i for i, l in enumerate(lines, 1) if "DocumentBuilderFactory.newInstance()" in l and not _is_comment_line(l)), 0)
                    if ln:
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-SAST-{counter:04d}",
                                vulnerability_name="XML External Entity (XXE) Misconfiguration",
                                severity=Severity.HIGH,
                                cwe="CWE-611",
                                owasp_mapping="A05:2021 - Security Misconfiguration",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="DocumentBuilderFactory instantiated without disabling DOCTYPE declarations.",
                                impact="Local file disclosure, SSRF, or denial of service via XML entity expansion.",
                                attack_scenario="Attacker submits crafted XML containing external ENTITY declarations.",
                                recommendation='Set feature "[http://apache.org/xml/features/disallow-doctype-decl](http://apache.org/xml/features/disallow-doctype-decl)" to true.',
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-SAST",
                                rule_id="tirscr.java.xxe.dbf-unhardened",
                            )
                        )

                for line_no, line in enumerate(lines, start=1):
                    if _is_comment_line(line):
                        continue
                    for rule_id, title, sev, cwe, owasp, pat, remediation in CONTEXT_RULES[ext]:
                        if pat.search(line):
                            counter += 1
                            findings.append(
                                Finding(
                                    finding_id=f"TIR-SAST-{counter:04d}",
                                    vulnerability_name=title,
                                    severity=sev,
                                    cwe=cwe,
                                    owasp_mapping=owasp,
                                    affected_file=rel,
                                    line_start=line_no,
                                    line_end=line_no,
                                    code_snippet=_snippet(lines, line_no),
                                    description=f"Contextual SAST rule '{rule_id}' detected {title}.",
                                    impact="Potential application compromise depending on input reachability.",
                                    attack_scenario="Untrusted user-controlled data reaches the flagged security-sensitive sink.",
                                    recommendation=remediation,
                                    confidence=Confidence.HIGH,
                                    source_engine="TIRscr-SAST",
                                    rule_id=rule_id,
                                )
                            )
        return findings