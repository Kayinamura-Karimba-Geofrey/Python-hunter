"""PYH-SECRET-001: Generic API Key Secret Detector."""

import re
from python_hunter.domain.analysis.context import AnalysisContext
from python_hunter.domain.common.enums import Confidence, Severity
from python_hunter.domain.secrets.models import SecretCandidate, SecretDetector, SecretType


class PYHSecret001GenericAPIKey(SecretDetector):
    """Detector for generic API key assignments and patterns."""

    PATTERN = re.compile(
        r"(?i)(api[_-]?key|apikey|x[_-]api[_-]key)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,64})['\"]"
    )

    def __init__(self) -> None:
        super().__init__(
            id="PYH-SECRET-001",
            name="Generic API Key Detector",
            secret_type=SecretType.API_KEY,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            description="Identifies generic API key credential strings assigned in code or configurations.",
            remediation="Extract API keys to environment variables or secret managers.",
        )

    def detect(self, content: str, file_path: str, context: AnalysisContext) -> list[SecretCandidate]:
        return self._detect_assignments(self.PATTERN, content, file_path)
