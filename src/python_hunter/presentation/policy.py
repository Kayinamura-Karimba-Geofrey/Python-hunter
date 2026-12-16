"""Exit Code and Policy Engine for Python Hunter CLI."""

from python_hunter.application.orchestrator.scan_context import ExitCode as ExitCode
from python_hunter.application.orchestrator.scan_context import ScanResult
from python_hunter.domain.policy.policy_models import GateResult, PolicyAction


class PolicyEngine:
    """Evaluates scan findings against the CLI severity threshold."""

    SEVERITY_ORDER = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "info": 0,
    }

    def evaluate(self, result: ScanResult, fail_on: str = "high") -> int:
        return self.evaluate_gate(result, fail_on).exit_code

    def evaluate_gate(self, result: ScanResult, fail_on: str = "high") -> GateResult:
        """Describe the gate decision used for the CLI exit code and saved record."""
        if result.failed_checks:
            return GateResult(PolicyAction.FAIL, 0, 0, 0, 0, ExitCode.INTERNAL_ERROR)

        severity = fail_on.lower()
        threshold = self.SEVERITY_ORDER.get(severity, self.SEVERITY_ORDER["high"])
        count = sum(
            self.SEVERITY_ORDER.get(finding.severity.value.lower(), 0) >= threshold
            for finding in result.findings
        )
        if count:
            label = severity if severity in self.SEVERITY_ORDER else "high"
            reason = f"{count} finding(s) met the {label.upper()} severity threshold."
            return GateResult(PolicyAction.FAIL, 1, 0, 0, 1, ExitCode.POLICY_VIOLATION, [reason])
        return GateResult(PolicyAction.PASS, 1, 1, 0, 0, ExitCode.SUCCESS)
