"""Unit tests for Step 39 — Security Testing & Safe Exploitability Verification."""

import tempfile
import unittest
from datetime import UTC, datetime

from python_hunter.application.services.security_app_service import SecurityApplicationService
from python_hunter.domain.common.enums import (
    TestSafetyLevel as SafetyLevel,
)
from python_hunter.domain.common.enums import (
    VerificationConfidence,
    VerificationMode,
    VerificationStatus,
)
from python_hunter.domain.verification.engine import (
    VerificationEngine,
)
from python_hunter.domain.verification.models import (
    VerificationAuthorization,
)
from python_hunter.domain.verification.payloads import SafePayloadRegistry
from python_hunter.domain.verification.planner import SafetyValidator
from python_hunter.infrastructure.storage.scan_store import ScanResultStore


class TestSecurityVerificationEngine(unittest.TestCase):
    """Verifies passive evidence upgrades, safety authorization validator, active sandbox execution, and refusal controls."""

    def setUp(self) -> None:
        self.engine = VerificationEngine()
        self._data_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._data_dir.cleanup)
        self.app_service = SecurityApplicationService(store=ScanResultStore(self._data_dir.name))

    def _record_scan_with_finding(self, finding_id: str) -> None:
        self.app_service.store.save_scan(
            {
                "scan_id": "scan-verify-1",
                "target": ".",
                "status": "COMPLETED",
                "created_at": datetime.now(UTC).isoformat(),
                "completed_at": datetime.now(UTC).isoformat(),
                "findings": [
                    {
                        "id": finding_id,
                        "fingerprint": "fp-1",
                        "rule_id": "PYH-AST-001",
                        "title": "SQL Injection in User Endpoint",
                        "severity": "HIGH",
                        "status": "OPEN",
                        "file_path": "src/api/users.py",
                        "confidence": "HIGH",
                        "reachability": "REACHABLE",
                        "source": "request.args.get('id')",
                        "sink": "cursor.execute()",
                    }
                ],
            }
        )

    def test_passive_verification_evidence_upgrade(self) -> None:
        """Verifies static evidence upgrades confidence without target execution."""
        finding = {
            "id": "f-sqli-01",
            "rule_id": "PYH-AST-001",
            "title": "Unsafe SQL Query Construction",
            "file_path": "src/db.py",
            "reachability": "REACHABLE",
            "source": "request.args.get('id')",
            "sink": "db.execute()",
            "confidence": "HIGH",
        }

        res = self.engine.verify_finding(finding, mode=VerificationMode.PASSIVE)
        self.assertEqual(res.verification_status, VerificationStatus.LIKELY_EXPLOITABLE)
        self.assertEqual(res.confidence, VerificationConfidence.HIGH)
        self.assertEqual(res.safety_level, SafetyLevel.PASSIVE_ONLY)
        self.assertIn("Passive Verification Confirmed", res.evidence)

    def test_safety_validator_denylist_blocking(self) -> None:
        """Verifies SafetyValidator blocks production IPs, cloud metadata, and external targets."""
        # Cloud Metadata IMDS
        allowed, reason = SafetyValidator.is_target_allowed("http://169.254.169.254/latest/meta-data")
        self.assertFalse(allowed)
        self.assertIn("denylist", reason.lower())

        # Production Domain
        allowed, reason = SafetyValidator.is_target_allowed("https://api.production.company.com")
        self.assertFalse(allowed)

        # Authorized Localhost
        allowed, reason = SafetyValidator.is_target_allowed("http://127.0.0.1:8080")
        self.assertTrue(allowed)

    def test_active_verification_refusal_without_authorization(self) -> None:
        """Verifies active verification is strictly REFUSED without explicit valid authorization."""
        finding = {
            "id": "f-cmdi-01",
            "rule_id": "PYH-AST-004",
            "title": "Unsafe os.system command execution",
            "file_path": "src/utils.py",
        }

        res = self.engine.verify_finding(
            finding, mode=VerificationMode.ACTIVE, authorization=None, target="http://127.0.0.1:8080"
        )
        self.assertEqual(res.verification_status, VerificationStatus.NOT_VERIFIED)
        self.assertEqual(res.test_method, "PLANNER_REFUSAL")
        self.assertIn("requires explicit --authorized-target", res.evidence)

    def test_active_verification_dry_run(self) -> None:
        """Verifies dry-run mode previews test plan without execution."""
        finding = {
            "id": "f-cmdi-01",
            "rule_id": "PYH-AST-004",
            "title": "Unsafe os.system command execution",
            "file_path": "src/utils.py",
        }
        auth = VerificationAuthorization.create_temporary_authorization("http://127.0.0.1:8080")

        res = self.engine.verify_finding(
            finding, mode=VerificationMode.ACTIVE, authorization=auth, target="http://127.0.0.1:8080", dry_run=True
        )
        self.assertEqual(res.verification_status, VerificationStatus.NOT_TESTED)
        self.assertEqual(res.test_method, "DRY_RUN")
        self.assertIn("DRY RUN", res.evidence)

    def test_application_service_verification_flow(self) -> None:
        """Verifies SecurityApplicationService integration for passive and active verification."""
        self._record_scan_with_finding("f-sqli-01")

        # Passive Service Verification
        res_p = self.app_service.verify_finding("f-sqli-01", active=False)
        self.assertIn(res_p["verification_status"], ("LIKELY_EXPLOITABLE", "VERIFIED", "NOT_VERIFIED"))

        # Active Service Verification with Target Authorization
        self.app_service.authorize_verification_target("http://127.0.0.1:8080")
        res_a = self.app_service.verify_finding("f-sqli-01", active=True, target="http://127.0.0.1:8080", dry_run=True)
        self.assertEqual(res_a["test_method"], "DRY_RUN")

    def test_application_service_verification_unknown_finding(self) -> None:
        """Verification refuses findings that no recorded scan produced."""
        with self.assertRaises(LookupError):
            self.app_service.verify_finding("does-not-exist")

    def test_payload_redaction(self) -> None:
        """Verifies secret redactor strips sensitive keys from payloads."""
        raw_log = "Sending request with api_key='sk_live_secret12345' to target"
        redacted = SafePayloadRegistry.redact_payload(raw_log)
        self.assertNotIn("sk_live_secret12345", redacted)
        self.assertIn("[REDACTED_VERIFICATION_PAYLOAD]", redacted)


if __name__ == "__main__":
    unittest.main()
