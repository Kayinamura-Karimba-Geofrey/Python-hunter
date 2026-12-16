"""Unit tests for Step 30 Security Intelligence API & Developer Layer (without hard external web dependencies)."""

import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from python_hunter.application.orchestrator.scan_orchestrator import ScanOrchestrator
from python_hunter.application.services.security_app_service import SecurityApplicationService
from python_hunter.infrastructure.storage.scan_store import ScanResultStore


class TestSecurityApiEngine(unittest.TestCase):
    """Test suite for SecurityApplicationService, system info, scan jobs, and CLI/API application layer parity."""

    def setUp(self) -> None:
        self.app_service = SecurityApplicationService()

    def test_system_info_service(self) -> None:
        info = self.app_service.get_system_info()
        self.assertIn("Python Hunter", info["name"])
        self.assertEqual(info["status"], "OPERATIONAL")
        self.assertIn("Python", info["supported_languages"])

    def test_execute_scan_service(self) -> None:
        res = self.app_service.execute_scan(".", profile="strict")
        self.assertIn("findings_count", res)
        self.assertIn("risk_score", res)
        self.assertIn("gate_status", res)
        self.assertIn("exit_code", res)


def test_concurrent_scan_jobs_use_separate_repository_managers(tmp_path: Path) -> None:
    service = SecurityApplicationService(store=ScanResultStore(tmp_path / "history"))
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    barrier = Barrier(2)
    managers = []
    run_scan = ScanOrchestrator.run_scan

    def overlapping_scan(orchestrator: ScanOrchestrator, target: str):
        managers.append(orchestrator.repo_manager)
        barrier.wait(timeout=5)
        return run_scan(orchestrator, target)

    with patch.object(ScanOrchestrator, "run_scan", overlapping_scan), ThreadPoolExecutor(2) as pool:
        scans = [pool.submit(service.execute_scan, str(path)) for path in (first, second)]
        assert {scan.result(timeout=10)["target"] for scan in scans} == {str(first), str(second)}
    assert len(managers) == 2
    assert managers[0] is not managers[1]


if __name__ == "__main__":
    unittest.main()
