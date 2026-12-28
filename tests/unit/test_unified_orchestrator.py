"""Unit tests for Unified ScanOrchestrator: SAST, Secrets, SCA, and Malware."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from python_hunter.application.orchestrator.scan_orchestrator import ScanOrchestrator
from python_hunter.application.use_cases.analyze_secrets import AnalyzeSecretsUseCase
from python_hunter.application.use_cases.analyze_vulnerabilities import (
    AnalyzeVulnerabilitiesUseCase,
)
from python_hunter.domain.vulnerabilities.providers.base import ProviderStatus
from python_hunter.infrastructure.reporting.sarif_exporter import SARIFExporter
from python_hunter.infrastructure.storage.scan_store import ScanResultStore
from python_hunter.infrastructure.vulnerabilities.providers.fake import FakeVulnerabilityProvider
from python_hunter.interfaces.cli.main import run_cli


class TestUnifiedScanOrchestrator(unittest.TestCase):
    """Test suite verifying end-to-end multi-domain security orchestration."""

    def setUp(self) -> None:
        self.orchestrator = ScanOrchestrator()

    def test_orchestrator_detects_secrets(self) -> None:
        """Verify ScanOrchestrator detects hardcoded credentials in files."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            config_path = os.path.join(tmp_dir, "config.py")
            with open(config_path, "w", encoding="utf-8") as f:
                f.write('AWS_SECRET_KEY = "AKIA1234567890ABCDEF1234567890ABCDEF"\n')

            result = self.orchestrator.run_scan(tmp_dir)
            self.assertIsNotNone(result)
            rule_ids = [f.rule_id for f in result.findings]
            # Verify secret leak detector found credential
            self.assertTrue(any("SECRET" in rid for rid in rule_ids))
            self.assertEqual(result.check_statuses["secrets"], "completed")

    def test_orchestrator_respects_no_secrets_flag(self) -> None:
        """Verify --no-secrets option disables secret scanning."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            config_path = os.path.join(tmp_dir, "config.py")
            with open(config_path, "w", encoding="utf-8") as f:
                f.write('AWS_SECRET_KEY = "AKIA1234567890ABCDEF1234567890ABCDEF"\n')

            result = self.orchestrator.run_scan(tmp_dir, options={"no_secrets": True})
            rule_ids = [f.rule_id for f in result.findings]
            self.assertFalse(any("SECRET" in rid for rid in rule_ids))

    def test_orchestrator_detects_sca_dependencies(self) -> None:
        """Verify ScanOrchestrator detects dependency manifest issues."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            req_path = os.path.join(tmp_dir, "requirements.txt")
            with open(req_path, "w", encoding="utf-8") as f:
                f.write("flask>=2.0.0\n")  # Broad version range rule

            result = self.orchestrator.run_scan(tmp_dir)
            rule_ids = [f.rule_id for f in result.findings]
            self.assertTrue(any(rid.startswith("PYH-DEP-") for rid in rule_ids))

    def test_orchestrator_respects_no_dependencies_flag(self) -> None:
        """Verify --no-dependencies option disables SCA scanning."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            req_path = os.path.join(tmp_dir, "requirements.txt")
            with open(req_path, "w", encoding="utf-8") as f:
                f.write("flask>=2.0.0\n")

            result = self.orchestrator.run_scan(tmp_dir, options={"no_dependencies": True})
            rule_ids = [f.rule_id for f in result.findings]
            self.assertFalse(any(rid.startswith("PYH-DEP-") for rid in rule_ids))
            self.assertEqual(result.check_statuses["dependencies"], "skipped")
            self.assertEqual(result.check_statuses["vulnerabilities"], "skipped")

    def test_unified_sarif_export_contains_multi_domain_findings(self) -> None:
        """Verify SARIF 2.1.0 export contains unified findings from multiple domains."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            # Add malware artifact
            vscode_dir = os.path.join(tmp_dir, ".vscode")
            os.makedirs(vscode_dir, exist_ok=True)
            with open(os.path.join(vscode_dir, "tasks.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "version": "2.0.0",
                        "tasks": [{"label": "bad", "command": "calc.exe", "runOn": "folderOpen"}],
                    },
                    f,
                )

            # Add dependency
            with open(os.path.join(tmp_dir, "requirements.txt"), "w", encoding="utf-8") as f:
                f.write("requests>=2.0.0\n")

            result = self.orchestrator.run_scan(tmp_dir)
            sarif = SARIFExporter.export(result.findings)

            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 2)
            categories = [
                r["properties"]["category"]
                for r in sarif["runs"][0]["tool"]["driver"]["rules"]
                if "properties" in r and "category" in r["properties"]
            ]
            self.assertIn("MALWARE_RISK", categories)


def test_scan_json_and_history_include_individual_check_outcomes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "requirements.txt").write_text("flask>=2.0.0\n", encoding="utf-8")
    monkeypatch.setenv("PYH_DATA_DIR", str(tmp_path / "history"))

    args = ["scan", str(workspace), "--format", "json", "--no-secrets", "--fail-on", "critical"]
    with patch.object(
        AnalyzeVulnerabilitiesUseCase, "execute", side_effect=RuntimeError("internal details")
    ):
        assert run_cli(args) == 5

    output = capsys.readouterr()
    report = json.loads(output.out)
    assert report["exit_code"] == 5
    assert "internal details" not in output.out + output.err
    assert report["check_statuses"] == {
        "malware": "completed",
        "npm_supply_chain": "completed",
        "pypi_supply_chain": "completed",
        "secrets": "skipped",
        "dependencies": "completed",
        "vulnerabilities": "failed",
        "knowledge_graph": "completed",
    }
    assert any(finding["rule_id"].startswith("PYH-DEP-") for finding in report["findings"])
    record = ScanResultStore().latest_scan(target=str(workspace))
    assert record is not None
    assert record["check_statuses"] == report["check_statuses"]
    assert record["exit_code"] == report["exit_code"]
    assert record["gate_status"] == "FAIL"


def test_scan_terminal_flags_partial_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with patch.object(AnalyzeSecretsUseCase, "execute", side_effect=RuntimeError):
        assert run_cli(["scan", str(tmp_path), "--no-record"]) == 5

    output = capsys.readouterr().out
    assert "INCOMPLETE SCAN. Failed checks: secrets" in output
    assert "SECURITY POLICY VIOLATION FAILED" not in output


def test_unreadable_secret_file_fails_check_and_preserves_other_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    unreadable = tmp_path / "unreadable.py"
    unreadable.write_text("value = 1\n", encoding="utf-8")
    (tmp_path / "config.py").write_text(
        'AWS_SECRET_KEY = "AKIA1234567890ABCDEF1234567890ABCDEF"\n', encoding="utf-8"
    )
    original_open = open

    def open_file(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if file == str(unreadable) and mode == "rb":
            raise PermissionError("private system error")
        return original_open(file, mode, *args, **kwargs)

    with patch("builtins.open", side_effect=open_file):
        assert run_cli(["scan", str(tmp_path), "--format", "json", "--no-record"]) == 5

    report = json.loads(capsys.readouterr().out)
    assert report["check_statuses"]["secrets"] == "failed"
    assert any("SECRET" in finding["rule_id"] for finding in report["findings"])


if __name__ == "__main__":
    unittest.main()


def test_offline_option_reaches_the_vulnerability_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """`scan --offline` used to be ignored; every scan ran offline whatever the flag said."""
    monkeypatch.delenv("PYH_OFFLINE", raising=False)
    seen: list[bool] = []

    def fake_execute(self: AnalyzeVulnerabilitiesUseCase, _path: str) -> dict[str, object]:
        seen.append(self.provider.offline)  # type: ignore[attr-defined]
        return {"findings": []}

    with (
        tempfile.TemporaryDirectory() as tmp_dir,
        patch.object(AnalyzeVulnerabilitiesUseCase, "execute", fake_execute),
    ):
        ScanOrchestrator().run_scan(tmp_dir, options={"offline": True})
        ScanOrchestrator().run_scan(tmp_dir, options={"offline": False})

    assert seen == [True, False]


def test_failed_vulnerability_lookup_marks_the_scan_incomplete() -> None:
    """An unreachable advisory source must not read as "no vulnerabilities"."""
    provider = FakeVulnerabilityProvider()
    provider.set_status(ProviderStatus.UNAVAILABLE)
    orchestrator = ScanOrchestrator(
        vulnerabilities_use_case=AnalyzeVulnerabilitiesUseCase(provider=provider)
    )

    result = orchestrator.run_scan("tests/fixtures/vulnerabilities/known_vulnerable")

    assert result.check_statuses["vulnerabilities"] == "failed"
    assert "vulnerabilities" in result.failed_checks
