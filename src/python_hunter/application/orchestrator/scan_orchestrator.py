"""Scan Orchestrator implementation for Python Hunter."""

from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from typing import Any, cast

from python_hunter.application.orchestrator.scan_context import (
    CheckStatus,
    ExecutionStatus,
    ExitCode,
    ScanContext,
    ScanResult,
)
from python_hunter.application.use_cases.analyze_dependencies import AnalyzeDependenciesUseCase
from python_hunter.application.use_cases.analyze_knowledge_graph import AnalyzeKnowledgeGraphUseCase
from python_hunter.application.use_cases.analyze_secrets import AnalyzeSecretsUseCase
from python_hunter.application.use_cases.analyze_vulnerabilities import (
    AnalyzeVulnerabilitiesUseCase,
)
from python_hunter.domain.dependencies.npm_supply_chain import NPMSupplyChainAnalyzer
from python_hunter.domain.dependencies.pypi_supply_chain import PyPISupplyChainAnalyzer
from python_hunter.domain.discovery.language_detector import LanguageDetector
from python_hunter.domain.findings.finding import Finding
from python_hunter.domain.malware.analyzers.polinrider_detector import PolinRiderDetector
from python_hunter.domain.malware.cleaners.polinrider_cleaner import PolinRiderCleaner
from python_hunter.infrastructure.repository.repository_manager import RepositoryManager
from python_hunter.infrastructure.repository.target_resolver import TargetResolver


class ScanOrchestrator:
    """Coordinates target resolution, repository acquisition, language detection, SAST, secrets, SCA, malware, risk calculation, and report generation."""

    def __init__(
        self, vulnerabilities_use_case: AnalyzeVulnerabilitiesUseCase | None = None
    ) -> None:
        self.target_resolver = TargetResolver()
        self.repo_manager = RepositoryManager()
        self.language_detector = LanguageDetector()
        self.graph_use_case = AnalyzeKnowledgeGraphUseCase()
        self.polinrider_detector = PolinRiderDetector()
        self.polinrider_cleaner = PolinRiderCleaner()
        self.npm_supply_chain = NPMSupplyChainAnalyzer()
        self.pypi_supply_chain = PyPISupplyChainAnalyzer()
        self.secrets_use_case = AnalyzeSecretsUseCase()
        self.dependencies_use_case = AnalyzeDependenciesUseCase()
        # None: built per scan, so the scan's "offline" option decides whether OSV is queried.
        self.vulnerabilities_use_case = vulnerabilities_use_case

    def run_scan(
        self,
        target_str: str,
        branch: str = "",
        commit: str = "",
        tag: str = "",
        fail_on: str = "high",
        options: dict[str, Any] | None = None,
    ) -> ScanResult:
        """Executes full scan pipeline on local or remote target."""
        options = options or {}
        scan_target = self.target_resolver.resolve(
            target_str, branch=branch, commit=commit, tag=tag
        )
        context = ScanContext(target=scan_target, options=options)

        try:
            local_path = self.repo_manager.acquire_target(
                scan_target,
                timeout=options.get("timeout"),
                idle_timeout=options.get("idle_timeout"),
            )
            context.workspace_path = local_path

            # Detect Languages
            detected_langs = self.language_detector.detect_languages(local_path)
            context.options["detected_languages"] = [lang.value for lang in detected_langs]

            # 1. Detect PolinRider / TasksJacker Malware
            malware_findings = self.polinrider_detector.detect(local_path)

            # Automated Cleanup if requested
            if options.get("clean", False):
                cleanup_result = self.polinrider_cleaner.clean(local_path)
                context.options["cleanup_result"] = cleanup_result

            # 2. Analyze NPM Supply Chain
            npm_findings = self.npm_supply_chain.analyze_workspace(local_path)

            # 3. Analyze PyPI Supply Chain
            pypi_findings = self.pypi_supply_chain.analyze_workspace(local_path)

            # 4. Scan Secrets
            secrets_status, secret_findings = self._run_optional_check(
                self.secrets_use_case.execute,
                local_path,
                enabled=not options.get("no_secrets", False),
            )

            # 5. Scan SCA Dependencies & Vulnerabilities
            sca_enabled = not (
                options.get("no_dependencies", False) or options.get("no_sca", False)
            )
            dependencies_status, dependency_findings = self._run_optional_check(
                self.dependencies_use_case.execute, local_path, enabled=sca_enabled
            )
            vulnerabilities_use_case = (
                self.vulnerabilities_use_case
                or AnalyzeVulnerabilitiesUseCase(offline=True if options.get("offline") else None)
            )
            vulnerabilities_status, vulnerability_findings = self._run_optional_check(
                vulnerabilities_use_case.execute, local_path, enabled=sca_enabled
            )

            # Aggregate all multi-domain findings
            raw_findings = (
                malware_findings
                + npm_findings
                + pypi_findings
                + secret_findings
                + dependency_findings
                + vulnerability_findings
            )
            all_findings = self._deduplicate_findings(raw_findings)

            # Execute Knowledge Graph & Attack Path Analysis
            graph, attack_paths, project_risk = self.graph_use_case.execute(local_path)

            severities = {finding.severity.value for finding in all_findings}
            has_violations = bool(severities & {"CRITICAL", "HIGH"})
            if severities and project_risk:
                if has_violations:
                    project_risk.overall_score = max(project_risk.overall_score, 90.0)
                elif "MEDIUM" in severities:
                    project_risk.overall_score = max(project_risk.overall_score, 50.0)
                else:
                    project_risk.overall_score = max(project_risk.overall_score, 20.0)

            context.end_time = datetime.now(UTC).isoformat()
            result = ScanResult(
                context=context,
                findings=all_findings,
                graph=graph,
                attack_paths=attack_paths,
                project_risk=project_risk,
                exit_code=ExitCode.POLICY_VIOLATION if has_violations else ExitCode.SUCCESS,
                check_statuses={
                    "malware": CheckStatus.COMPLETED,
                    "npm_supply_chain": CheckStatus.COMPLETED,
                    "pypi_supply_chain": CheckStatus.COMPLETED,
                    "secrets": secrets_status,
                    "dependencies": dependencies_status,
                    "vulnerabilities": vulnerabilities_status,
                    "knowledge_graph": CheckStatus.COMPLETED,
                },
            )
            if result.failed_checks:
                result.execution_status = ExecutionStatus.ANALYSIS_FAILED
                result.exit_code = ExitCode.INTERNAL_ERROR
            return result
        finally:
            self.repo_manager.cleanup()

    @staticmethod
    def _run_optional_check(
        execute: Callable[[str], Mapping[str, object]],
        local_path: str,
        *,
        enabled: bool,
    ) -> tuple[CheckStatus, list[Finding]]:
        """Run a check whose failure allows the remaining checks to continue."""
        if not enabled:
            return CheckStatus.SKIPPED, []
        try:
            result = execute(local_path)
            findings = list(cast(Iterable[Finding], result.get("findings", [])))
        except Exception:
            return CheckStatus.FAILED, []
        status = CheckStatus.FAILED if result.get("files_failed") else CheckStatus.COMPLETED
        return status, findings

    @staticmethod
    def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
        """Deduplicates findings based on rule ID, file location, and evidence."""
        seen: set[tuple[str, str, int, str]] = set()
        deduped: list[Finding] = []
        for f in findings:
            line = f.location.line_start if f.location else 0
            key = (f.rule_id, f.file_path, line, f.evidence)
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        return deduped
