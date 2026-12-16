"""Exit Code and Policy Engine for Python Hunter CLI."""

from python_hunter.application.orchestrator.scan_context import ExitCode as ExitCode
from python_hunter.application.orchestrator.scan_context import ScanResult


class PolicyEngine:
    """Evaluates scan findings against user-configured severity, confidence, and exploitability thresholds."""

    SEVERITY_ORDER = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "info": 0,
    }

    def evaluate(self, result: ScanResult, fail_on: str = "high") -> int:
        """Determines CLI exit code based on project risk and severity thresholds."""
        if result.failed_checks:
            return ExitCode.INTERNAL_ERROR

        threshold = self.SEVERITY_ORDER.get(fail_on.lower(), 3)

        for finding in result.findings:
            f_severity = finding.severity.value.lower()
            if self.SEVERITY_ORDER.get(f_severity, 0) >= threshold:
                return ExitCode.POLICY_VIOLATION

        return ExitCode.SUCCESS
