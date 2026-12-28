"""Integration Tests for CLI Vulnerabilities Command."""

import json
import os
import tempfile
import unittest
from io import StringIO
from unittest.mock import patch

from python_hunter.domain.vulnerabilities.providers.base import VulnerabilityLookupError
from python_hunter.interfaces.cli.commands.vulnerabilities import run_vulnerabilities_command

TARGET = "tests/fixtures/vulnerabilities/known_vulnerable"
BATCH_QUERY = "python_hunter.infrastructure.vulnerabilities.providers.osv.OSVProvider.batch_query"


class TestCLIVulnerabilitiesCommand(unittest.TestCase):
    """Integration test suite verifying 'python-hunter vulnerabilities' CLI output and options."""

    def test_cli_vulnerabilities_text_format(self) -> None:
        target = "tests/fixtures/vulnerabilities/known_vulnerable"

        stdout_capture = StringIO()
        with patch("sys.stdout", stdout_capture):
            exit_code = run_vulnerabilities_command([target, "--offline"])

        self.assertEqual(exit_code, 0)
        output = stdout_capture.getvalue()
        self.assertIn("Python Hunter Vulnerability Intelligence Analysis", output)
        self.assertIn("Dependencies Analyzed", output)

    def test_cli_vulnerabilities_json_format(self) -> None:
        target = "tests/fixtures/vulnerabilities/known_vulnerable"

        stdout_capture = StringIO()
        with patch("sys.stdout", stdout_capture):
            exit_code = run_vulnerabilities_command([target, "--offline", "--format", "json"])

        self.assertEqual(exit_code, 0)
        data = json.loads(stdout_capture.getvalue())
        self.assertIn("summary", data)
        self.assertIn("findings", data)
        self.assertIn("matches", data)

    def _run(self, args: list[str], offline_env: str) -> tuple[int, str, str, int]:
        """Run with an empty cache and a failing OSV; return code, stdout, stderr, OSV calls."""
        out, err = StringIO(), StringIO()
        with (
            tempfile.TemporaryDirectory() as data_dir,
            patch.dict(os.environ, {"PYH_OFFLINE": offline_env, "PYH_DATA_DIR": data_dir}),
            patch(BATCH_QUERY, side_effect=VulnerabilityLookupError("OSV is down")) as query,
            patch("sys.stdout", out),
            patch("sys.stderr", err),
        ):
            code = run_vulnerabilities_command([TARGET, *args])
        return code, out.getvalue(), err.getvalue(), query.call_count

    def test_offline_env_is_honoured_without_the_flag(self) -> None:
        code, out, _, calls = self._run([], offline_env="1")
        self.assertEqual((code, calls), (0, 0))
        self.assertIn("Not checked (no offline record): requests", out)
        self.assertNotIn("No vulnerable dependencies identified", out)

    def test_failed_lookup_exits_2_without_a_result(self) -> None:
        code, out, err, calls = self._run([], offline_env="")
        self.assertEqual((code, calls), (2, 1))
        self.assertEqual(out, "")
        self.assertIn("vulnerability lookup failed: OSV is down", err)


if __name__ == "__main__":
    unittest.main()
