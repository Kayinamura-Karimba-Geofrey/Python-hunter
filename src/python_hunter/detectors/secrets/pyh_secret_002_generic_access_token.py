"""PYH-SECRET-002: Generic Access Token Detector."""

import re
from python_hunter.domain.analysis.context import AnalysisContext
from python_hunter.domain.common.enums import Confidence, Severity
from python_hunter.domain.secrets.models import SecretCandidate, SecretDetector, SecretType


class PYHSecret002GenericAccessToken(SecretDetector):
    """Detector for access tokens and bearer tokens."""

    PATTERN = re.compile(
        r"(?i)(access[_-]?token|auth[_-]?token|bearer[_-]?token|oauth[_-]?token)\s*[:=]\s*['\"]([A-Za-z0-9_\-\.]{16,128})['\"]"
    )

    def __init__(self) -> None:
        super().__init__(
            id="PYH-SECRET-002",
            name="Generic Access Token Detector",
            secret_type=SecretType.ACCESS_TOKEN,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            description="Identifies access tokens and OAuth bearer tokens assigned in source code.",
            remediation="Move access tokens to external configuration or vault secret stores.",
        )

    def detect(self, content: str, file_path: str, context: AnalysisContext) -> list[SecretCandidate]:
        return self._detect_assignments(self.PATTERN, content, file_path)
