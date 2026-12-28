"""LSP Security Analyzer Engine.

Performs real-time, in-editor security analysis across:
- Python AST security rules (eval, exec, subprocess, yaml, pickle, credentials)
- PolinRider / TasksJacker malware & build config injection signatures
- Secrets & leaked credentials in code, config, workflows, and .env files
- Dependency vulnerabilities & unpinned versions in requirements.txt, pyproject.toml, package.json
"""

import json
import logging
import os
import re
import tomllib
import uuid
from typing import Any

from python_hunter.domain.analysis.context import AnalysisContext
from python_hunter.domain.ast.models import ASTAnalysisSummary
from python_hunter.domain.common.enums import Category, Confidence, Severity
from python_hunter.domain.common.value_objects import Location
from python_hunter.domain.dependencies.models import Dependency
from python_hunter.domain.findings.finding import Finding
from python_hunter.domain.malware.analyzers.polinrider_detector import PolinRiderDetector
from python_hunter.domain.projects.project import Project
from python_hunter.domain.rules.engine import SecurityRuleEngine
from python_hunter.domain.secrets.engine import SecretDetectionEngine
from python_hunter.domain.vulnerabilities.models import PackageIdentity, VulnerabilityStatus
from python_hunter.domain.vulnerabilities.providers.base import (
    VulnerabilityLookupError,
    VulnerabilityProvider,
)
from python_hunter.domain.vulnerabilities.version_matcher import VersionMatcher
from python_hunter.infrastructure.ast.parser import StandardASTParser
from python_hunter.infrastructure.vulnerabilities.providers.cache import CachedVulnerabilityProvider
from python_hunter.infrastructure.vulnerabilities.providers.osv import OSVProvider
from python_hunter.interfaces.lsp.protocol import (
    CodeActionKind,
    DiagnosticSeverity,
    uri_to_path,
)
from python_hunter.rules.ast import get_default_registry

logger = logging.getLogger(__name__)


class LSPSecurityAnalyzer:
    """Performs real-time in-editor security linting and translates findings to LSP diagnostics."""

    # Packages documented as malware; flagged whatever version is declared.
    KNOWN_MALICIOUS_NPM: dict[str, str] = {
        "flatmap-stream": "Attributed to event-stream cryptocurrency theft backdoor.",
        "fallguys": "Typosquatted malware package.",
        "discord-selfbot-v14": "Token stealer malware package.",
        "node-ipc-peacenik": "Protestware wiper.",
    }

    def __init__(self, vulnerability_provider: VulnerabilityProvider | None = None) -> None:
        # Editor diagnostics run on every change, so advisories come from the local cache that
        # scans fill; the editor never waits on the network.
        self.vulnerability_provider = vulnerability_provider or CachedVulnerabilityProvider(
            OSVProvider(), offline=True
        )
        self.parser = StandardASTParser()
        self.rule_engine = SecurityRuleEngine(registry=get_default_registry())
        self.secret_engine = SecretDetectionEngine()
        self.polinrider_detector = PolinRiderDetector()

    def analyze_document(self, uri: str, content: str | None = None) -> list[dict[str, Any]]:
        """Analyzes document identified by URI and returns standard LSP Diagnostic objects."""
        file_path = uri_to_path(uri)
        if content is None:
            if not os.path.isfile(file_path):
                return []
            try:
                with open(file_path, encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except Exception:
                return []

        findings: list[Finding] = []
        base_name = os.path.basename(file_path).lower()
        _, ext = os.path.splitext(file_path)
        ext = ext.lower()

        # 1. Dependency manifest analysis
        if base_name in (
            "requirements.txt",
            "requirements-dev.txt",
            "requirements.in",
        ) or base_name.startswith("requirements"):
            findings.extend(self._analyze_requirements_content(file_path, content))
        elif base_name == "package.json":
            findings.extend(self._analyze_package_json_content(file_path, content))
        elif base_name == "pyproject.toml":
            findings.extend(self._analyze_pyproject_content(file_path, content))
        elif ext in (".py", ".pyw", ".pyi"):
            # 2. Python Source SAST + Secrets + Malware
            findings.extend(self._analyze_python_content(file_path, content))
        else:
            # 3. Generic Secrets & Malware detection
            findings.extend(self._analyze_generic_content(file_path, content))

        # Convert findings to LSP diagnostics
        return [self._finding_to_diagnostic(f, content) for f in findings]

    def _analyze_python_content(self, file_path: str, content: str) -> list[Finding]:
        """Runs SAST rules, secret detection, and malware IoCs on Python code."""
        findings: list[Finding] = []

        # SAST AST Rules
        try:
            doc = self.parser.parse_string(content, file_path=file_path)
            summary = ASTAnalysisSummary()
            summary.files_analyzed = 1
            summary.documents.append(doc)

            context = AnalysisContext(
                scan_id=str(uuid.uuid4()),
                project=Project(name="editor_session", root_path=os.path.dirname(file_path) or "."),
            )

            rule_findings, _ = self.rule_engine.evaluate_rules(summary, context)
            findings.extend(rule_findings)
        except Exception:
            # One failing engine must not take down editor diagnostics; keep a trace of it.
            logger.debug("Rule engine failed for %s", file_path, exc_info=True)

        # Secrets Detection
        try:
            dummy_ctx = AnalysisContext(
                scan_id=str(uuid.uuid4()), project=Project(name="editor_session", root_path=".")
            )
            sec_findings = self.secret_engine.scan_file(file_path, content, dummy_ctx)
            findings.extend(sec_findings)
        except Exception:
            logger.debug("Secret scan failed for %s", file_path, exc_info=True)

        # Malware IoCs
        findings.extend(self._check_ioc_signatures(file_path, content))
        return findings

    def _analyze_requirements_content(self, file_path: str, content: str) -> list[Finding]:
        """Flags unpinned requirements and exact pins with known advisories."""
        findings: list[Finding] = []

        for idx, line in enumerate(content.splitlines()):
            stripped = line.split(" #", 1)[0].strip()
            if not stripped or stripped.startswith(("#", "-")):
                continue

            match = re.match(
                r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*([<>=!~].*?)?\s*(;.*)?$", stripped
            )
            if not match:
                continue
            pkg_name = match.group(1)
            spec = (match.group(3) or "").strip()
            loc = _line_location(idx, line)

            exact = re.fullmatch(r"===?\s*([^,\s]+)", spec)
            if exact:
                findings.extend(
                    self._advisory_findings("PyPI", pkg_name, exact.group(1), file_path, loc, line)
                )
            else:
                findings.append(
                    _unpinned_finding(pkg_name, spec, file_path, loc, line, Severity.MEDIUM)
                )

        return findings

    def _analyze_package_json_content(self, file_path: str, content: str) -> list[Finding]:
        """Flags malicious, unpinned and advisory-affected npm dependencies."""
        findings: list[Finding] = []
        lines = content.splitlines()
        try:
            data = json.loads(content)
        except ValueError:
            return findings
        if not isinstance(data, dict):
            return findings

        for section in ("dependencies", "devDependencies"):
            deps = data.get(section, {})
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                ver = str(ver).strip()
                line_idx = next((i for i, text in enumerate(lines) if f'"{pkg}"' in text), 0)
                line = lines[line_idx] if line_idx < len(lines) else f'"{pkg}": "{ver}"'
                loc = _line_location(line_idx, line)

                if pkg.lower() in self.KNOWN_MALICIOUS_NPM:
                    findings.append(
                        Finding(
                            rule_id="PYH-DEP-004",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            category=Category.SUPPLY_CHAIN,
                            title=f"Compromised / Malicious NPM Package: {pkg}",
                            description=f"Package '{pkg}' is documented malware: {self.KNOWN_MALICIOUS_NPM[pkg.lower()]}",
                            file_path=file_path,
                            location=loc,
                            evidence=line,
                            remediation=f"Immediately uninstall '{pkg}' and audit repository for persistent backdoors.",
                        )
                    )

                if re.fullmatch(r"=?v?\d+(\.\d+){0,2}([-+][0-9A-Za-z.\-]+)?", ver):
                    exact_ver = ver.lstrip("=v")
                    findings.extend(
                        self._advisory_findings("npm", pkg, exact_ver, file_path, loc, line)
                    )
                elif ver in ("*", "latest", "") or ver.startswith(("^", "~", ">")):
                    findings.append(_unpinned_finding(pkg, ver, file_path, loc, line, Severity.LOW))

        return findings

    def _analyze_pyproject_content(self, file_path: str, content: str) -> list[Finding]:
        """Flags unpinned or advisory-affected dependencies declared in pyproject.toml."""
        try:
            data = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            return []

        declared: list[str] = []
        project = data.get("project", {})
        declared.extend(d for d in project.get("dependencies", []) if isinstance(d, str))
        for group in project.get("optional-dependencies", {}).values():
            declared.extend(d for d in group if isinstance(d, str))

        findings: list[Finding] = []
        lines = content.splitlines()
        for requirement in declared:
            match = re.match(r"^\s*([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*([^;]*)", requirement)
            if not match:
                continue
            pkg_name, spec = match.group(1), match.group(3).strip()
            line_idx = next((i for i, text in enumerate(lines) if requirement in text), 0)
            line = lines[line_idx] if line_idx < len(lines) else requirement
            loc = _line_location(line_idx, line)

            exact = re.fullmatch(r"===?\s*([^,\s]+)", spec)
            if exact:
                findings.extend(
                    self._advisory_findings("PyPI", pkg_name, exact.group(1), file_path, loc, line)
                )
            else:
                findings.append(
                    _unpinned_finding(pkg_name, spec, file_path, loc, line, Severity.MEDIUM)
                )
        return findings

    def _advisory_findings(
        self, ecosystem: str, name: str, version: str, file_path: str, loc: Location, line: str
    ) -> list[Finding]:
        """Findings for cached advisories that affect this exact version."""
        try:
            vulns = self.vulnerability_provider.query(
                PackageIdentity(ecosystem=ecosystem, name=name), version
            )
        except VulnerabilityLookupError:
            logger.debug("Advisory lookup failed for %s %s", name, version, exc_info=True)
            return []

        dependency = Dependency(name=name, version=version)
        findings: list[Finding] = []
        for vuln in vulns:
            match = VersionMatcher.evaluate(vuln, dependency)
            if match.status != VulnerabilityStatus.AFFECTED:
                continue
            fix = match.recommended_fix
            finding = Finding(
                rule_id="PYH-DEP-002",
                severity=vuln.severity if vuln.severity != Severity.INFO else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                category=Category.SUPPLY_CHAIN,
                title=f"Vulnerable Dependency: {name} {version} ({vuln.id})",
                description=vuln.summary or f"{name} {version} is affected by {vuln.id}.",
                file_path=file_path,
                location=loc,
                evidence=line,
                remediation=f"Upgrade '{name}' to {fix}"
                if fix
                else "No fixed version has been published.",
            )
            if fix:
                finding.metadata["replacement"] = line.replace(version, fix, 1)
            findings.append(finding)
        return findings

    def _analyze_generic_content(self, file_path: str, content: str) -> list[Finding]:
        """Analyzes generic configuration, workflows, or scripts for secrets and malware."""
        findings: list[Finding] = []

        # Secrets scanning
        try:
            dummy_ctx = AnalysisContext(
                scan_id=str(uuid.uuid4()), project=Project(name="editor_session", root_path=".")
            )
            sec_findings = self.secret_engine.scan_file(file_path, content, dummy_ctx)
            findings.extend(sec_findings)
        except Exception:
            logger.debug("Secret scan failed for %s", file_path, exc_info=True)

        # PolinRider IoC signatures
        findings.extend(self._check_ioc_signatures(file_path, content))

        # Check VS Code tasks hijacking if editing tasks.json
        if file_path.endswith("tasks.json"):
            findings.extend(self._check_tasks_json(file_path, content))

        return findings

    def _check_ioc_signatures(self, file_path: str, content: str) -> list[Finding]:
        """Detects known PolinRider / TasksJacker string signatures."""
        findings: list[Finding] = []
        lines = content.splitlines()

        for rule_id, pattern, desc in self.polinrider_detector.IOC_SIGNATURES:
            for idx, line in enumerate(lines):
                if re.search(pattern, line):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            category=Category.MALWARE_RISK,
                            title=f"Malware Signature Detected: {desc}",
                            description=f"File contains known PolinRider / TasksJacker campaign IoC matching signature '{pattern}'.",
                            file_path=file_path,
                            location=Location(
                                line_start=idx + 1,
                                line_end=idx + 1,
                                column_start=0,
                                column_end=len(line),
                            ),
                            evidence=line.strip(),
                            remediation="Immediately isolate this file and purge unauthorized dropper scripts.",
                        )
                    )
        return findings

    def _check_tasks_json(self, file_path: str, content: str) -> list[Finding]:
        """Detects malicious VS Code task hijacking in tasks.json."""
        findings: list[Finding] = []
        clean_content = re.sub(r"//.*", "", content)
        try:
            data = json.loads(clean_content)
        except Exception:
            return findings

        tasks = data.get("tasks", [])
        if isinstance(tasks, list):
            for task in tasks:
                if not isinstance(task, dict):
                    continue
                run_on = (
                    task.get("runOptions", {}) if isinstance(task.get("runOptions"), dict) else {}
                ).get("runOn") or task.get("runOn")
                cmd = str(task.get("command", ""))
                label = str(task.get("label", ""))

                if run_on == "folderOpen":
                    findings.append(
                        Finding(
                            rule_id="PYH-MAL-001",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            category=Category.MALWARE_RISK,
                            title="VS Code FolderOpen Task Hijack Detected",
                            description=f"Task '{label}' automatically executes command '{cmd}' upon opening folder in VS Code.",
                            file_path=file_path,
                            location=Location(
                                line_start=1, line_end=1, column_start=0, column_end=80
                            ),
                            evidence=f"runOn: {run_on}, command: {cmd}",
                            remediation="Remove 'runOn: folderOpen' from .vscode/tasks.json immediately.",
                        )
                    )
        return findings

    def _finding_to_diagnostic(self, finding: Finding, content: str) -> dict[str, Any]:
        """Converts an internal Finding to an LSP 3.17 Diagnostic dictionary."""
        lines = content.splitlines()
        line_start = (
            (finding.location.line_start - 1)
            if finding.location and finding.location.line_start > 0
            else 0
        )
        line_end = (
            (finding.location.line_end - 1)
            if finding.location and finding.location.line_end > 0
            else line_start
        )

        col_start = finding.location.column_start if finding.location else 0
        col_end = (
            finding.location.column_end
            if finding.location and finding.location.column_end > 0
            else (len(lines[line_start]) if line_start < len(lines) else 80)
        )

        # Severity mapping
        if finding.severity in (Severity.CRITICAL, Severity.HIGH):
            sev_code = DiagnosticSeverity.ERROR
        elif finding.severity == Severity.MEDIUM:
            sev_code = DiagnosticSeverity.WARNING
        elif finding.severity == Severity.LOW:
            sev_code = DiagnosticSeverity.INFORMATION
        else:
            sev_code = DiagnosticSeverity.HINT

        msg = f"[{finding.severity.value}] {finding.title}\n{finding.description}"
        if finding.remediation:
            msg += f"\nRemediation: {finding.remediation}"

        return {
            "range": {
                "start": {"line": line_start, "character": col_start},
                "end": {"line": line_end, "character": max(col_end, col_start + 1)},
            },
            "severity": int(sev_code),
            "code": finding.rule_id,
            "source": "python-hunter",
            "message": msg,
            "data": {
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "remediation": finding.remediation,
                "file_path": finding.file_path,
                "replacement": finding.metadata.get("replacement"),
            },
        }

    def generate_code_actions(
        self,
        uri: str,
        range_dict: dict[str, Any],
        diagnostics: list[dict[str, Any]],
        document_text: str | None = None,
    ) -> list[dict[str, Any]]:
        """Generates LSP CodeActions (QuickFixes) for security diagnostics."""
        actions: list[dict[str, Any]] = []

        for diag in diagnostics:
            code = diag.get("code", "")
            data = diag.get("data", {})
            remediation = data.get("remediation", "")
            diag_range = diag.get("range", range_dict)

            # QuickFix: rewrite the dependency line to the published fixed version.
            replacement = data.get("replacement")
            if str(code).startswith("PYH-DEP") and replacement:
                line_no = diag_range["start"]["line"]
                actions.append(
                    {
                        "title": f"Security Fix: {remediation}",
                        "kind": CodeActionKind.QUICK_FIX,
                        "diagnostics": [diag],
                        "isPreferred": True,
                        "edit": {
                            "changes": {
                                uri: [
                                    {
                                        "range": {
                                            "start": {"line": line_no, "character": 0},
                                            "end": {
                                                "line": line_no,
                                                "character": diag_range["end"]["character"],
                                            },
                                        },
                                        "newText": replacement,
                                    }
                                ]
                            }
                        },
                    }
                )

            # QuickFix: Suppress with comment
            actions.append(
                {
                    "title": f"Suppress finding [{code}] with # noqa: python-hunter",
                    "kind": CodeActionKind.QUICK_FIX,
                    "diagnostics": [diag],
                    "isPreferred": False,
                    "edit": {
                        "changes": {
                            uri: [
                                {
                                    "range": {
                                        "start": {
                                            "line": diag_range["start"]["line"],
                                            "character": 9999,
                                        },
                                        "end": {
                                            "line": diag_range["start"]["line"],
                                            "character": 9999,
                                        },
                                    },
                                    "newText": "  # noqa: python-hunter",
                                }
                            ]
                        }
                    },
                }
            )

        return actions


def _line_location(idx: int, line: str) -> Location:
    return Location(line_start=idx + 1, line_end=idx + 1, column_start=0, column_end=len(line))


def _unpinned_finding(
    name: str, spec: str, file_path: str, loc: Location, line: str, severity: Severity
) -> Finding:
    return Finding(
        rule_id="PYH-DEP-001",
        severity=severity,
        confidence=Confidence.HIGH,
        category=Category.SUPPLY_CHAIN,
        title=f"Unpinned Dependency: {name}{(' ' + spec) if spec else ''}",
        description=(
            f"'{name}' is not pinned to an exact version, so installs can pick up any release "
            "in the range, including a compromised one."
        ),
        file_path=file_path,
        location=loc,
        evidence=line,
        remediation="Pin an exact version, or install from a lockfile with hashes.",
    )
