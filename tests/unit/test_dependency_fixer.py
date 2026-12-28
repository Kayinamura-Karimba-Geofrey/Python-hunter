"""Unit tests for Automated Dependency Vulnerability Fixes & Version Bumping."""

import json
import os
import tempfile
import unittest
from unittest import mock

from python_hunter.application.use_cases.fix_dependencies import (
    FixDependenciesUseCase,
    advisories_from_matches,
    parse_github_remote,
)
from python_hunter.domain.dependencies.fixer import DependencyFixEngine
from python_hunter.domain.dependencies.models import Dependency, DependencyInventory
from python_hunter.domain.dependencies.vulnerability_intel import Advisory
from python_hunter.domain.vulnerabilities.models import (
    Vulnerability,
    VulnerabilityMatch,
    VulnerabilityStatus,
)
from python_hunter.domain.vulnerabilities.providers.base import VulnerabilityLookupError
from python_hunter.interfaces.cli.commands.fix import run_fix_command
from python_hunter.interfaces.cli.main import run_cli


class TestDependencyFixEngine(unittest.TestCase):
    """Test suite for manifest updating across requirements.txt, pyproject.toml, and package.json."""

    def test_fix_requirements_txt(self) -> None:
        raw = "# Core dependencies\nrequests>=2.0.0\nurllib3 # unpinned network\nclick==8.0.0\n"
        updates = {
            "requests": {
                "package_name": "requests",
                "old_version": ">=2.0.0",
                "new_version": "2.31.0",
                "reason": "Pin requests",
            },
            "urllib3": {
                "package_name": "urllib3",
                "old_version": "unpinned",
                "new_version": "2.0.7",
                "reason": "Pin urllib3",
            },
        }
        fixed, applied = DependencyFixEngine.fix_requirements_txt(raw, updates)

        self.assertEqual(len(applied), 2)
        self.assertIn("requests==2.31.0\n", fixed)
        self.assertIn("urllib3==2.0.7 # unpinned network\n", fixed)
        self.assertIn("click==8.0.0\n", fixed)

    def test_fix_requirements_txt_keeps_extras_and_markers(self) -> None:
        raw = 'requests[socks]>=2.0.0 ; python_version >= "3.8"  # proxy support\nurllib3[brotli]\n'
        updates = {
            "requests": {
                "package_name": "requests",
                "old_version": ">=2.0.0",
                "new_version": "2.31.0",
                "reason": "x",
            },
            "urllib3": {
                "package_name": "urllib3",
                "old_version": "unpinned",
                "new_version": "2.0.7",
                "reason": "x",
            },
        }
        fixed, applied = DependencyFixEngine.fix_requirements_txt(raw, updates)

        self.assertEqual(len(applied), 2)
        self.assertIn('requests[socks]==2.31.0; python_version >= "3.8" # proxy support\n', fixed)
        self.assertIn("urllib3[brotli]==2.0.7\n", fixed)

    def test_fix_pyproject_toml_does_not_touch_similar_names(self) -> None:
        raw = (
            "[project]\n"
            'dependencies = ["my-requests>=1.0", "requests[socks]>=2.0; python_version>\'3.8\'"]\n'
            "\n"
            "[tool.poetry.dependencies]\n"
            'grequests = "^0.6.0"\n'
            'httpx = "^0.20"\n'
        )
        updates = {
            "requests": {
                "package_name": "requests",
                "old_version": ">=2.0",
                "new_version": "2.31.0",
                "reason": "x",
            },
            "httpx": {
                "package_name": "httpx",
                "old_version": "^0.20",
                "new_version": "0.27.0",
                "reason": "x",
            },
        }
        fixed, applied = DependencyFixEngine.fix_pyproject_toml(raw, updates)

        self.assertEqual(len(applied), 2)
        self.assertIn('"my-requests>=1.0"', fixed)
        self.assertIn("\"requests[socks]==2.31.0; python_version>'3.8'\"", fixed)
        self.assertIn('grequests = "^0.6.0"', fixed)
        self.assertIn('httpx = "0.27.0"', fixed)

    def test_fix_pyproject_toml(self) -> None:
        raw = """[project]
name = "my-service"
version = "0.1.0"
dependencies = [
    "requests>=2.0.0",
    "flask",
    "gunicorn==20.0.0",
]
"""
        updates = {
            "requests": {
                "package_name": "requests",
                "old_version": ">=2.0.0",
                "new_version": "2.31.0",
                "reason": "Pin requests",
            },
            "flask": {
                "package_name": "flask",
                "old_version": "unpinned",
                "new_version": "3.0.0",
                "reason": "Pin flask",
            },
        }
        fixed, applied = DependencyFixEngine.fix_pyproject_toml(raw, updates)

        self.assertEqual(len(applied), 2)
        self.assertIn('"requests==2.31.0"', fixed)
        self.assertIn('"flask==3.0.0"', fixed)
        self.assertIn('"gunicorn==20.0.0"', fixed)

    def test_fix_package_json(self) -> None:
        raw = json.dumps(
            {"name": "frontend", "dependencies": {"lodash": "^4.17.0", "express": "4.18.0"}},
            indent=2,
        )
        updates = {
            "lodash": {
                "package_name": "lodash",
                "old_version": "^4.17.0",
                "new_version": "4.17.21",
                "reason": "Fix prototype pollution",
            },
        }
        fixed, applied = DependencyFixEngine.fix_package_json(raw, updates)

        self.assertEqual(len(applied), 1)
        data = json.loads(fixed)
        self.assertEqual(data["dependencies"]["lodash"], "4.17.21")
        self.assertEqual(data["dependencies"]["express"], "4.18.0")


class TestFixDependenciesUseCase(unittest.TestCase):
    """Test application use case for automated dependency fixing."""

    def test_use_case_dry_run_and_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            req_path = os.path.join(temp_dir, "requirements.txt")
            with open(req_path, "w", encoding="utf-8") as f:
                f.write("requests>=2.0.0\nflask\n")

            use_case = _stubbed_use_case(
                [Dependency(name="requests", version="2.25.0", version_constraint=">=2.0.0")],
                [_affected("requests", "2.25.0", ["2.31.0"], "GHSA-1")],
            )

            # 1. Dry run: files stay untouched
            dry_res = use_case.execute(temp_dir, dry_run=True)
            self.assertTrue(dry_res["dry_run"])
            self.assertEqual(dry_res["fixes_count"], 1)
            with open(req_path, encoding="utf-8") as f:
                self.assertIn("requests>=2.0.0", f.read())

            # 2. Live fix: the vulnerable package gets its published fix; flask has no
            # resolved version, so it is left alone rather than pinned to a guess.
            live_res = use_case.execute(temp_dir, dry_run=False)
            self.assertEqual(live_res["fixes_count"], 1)
            self.assertEqual(live_res["errors"], [])
            with open(req_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "requests==2.31.0\nflask\n")

    def test_use_case_rejects_missing_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            missing = os.path.join(temp_dir, "typo")
            with self.assertRaises(FileNotFoundError):
                _stubbed_use_case([], []).execute(missing)

    def test_use_case_scans_projects_under_paths_named_like_skipped_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = os.path.join(temp_dir, "venv-tools")
            os.makedirs(os.path.join(project, "node_modules"))
            with open(os.path.join(project, "requirements.txt"), "w", encoding="utf-8") as f:
                f.write("requests>=2.0\n")
            with open(
                os.path.join(project, "node_modules", "requirements.txt"), "w", encoding="utf-8"
            ) as f:
                f.write("requests>=2.0\n")

            use_case = _stubbed_use_case(
                [Dependency(name="requests", version="2.32.3", version_constraint=">=2.0")], []
            )
            res = use_case.execute(project)

            self.assertEqual(res["files_modified"], ["requirements.txt"])
            self.assertEqual(res["fixes"][0]["new_version"], "2.32.3")

    def test_advisories_use_lowest_published_fix_above_installed(self) -> None:
        advisories = advisories_from_matches(
            [
                _affected("jinja2", "3.1.2", ["2.11.3", "3.1.4", "3.1.3"], "GHSA-a"),
                _affected("jinja2", "3.1.2", [], "GHSA-b"),
                VulnerabilityMatch(
                    vulnerability=Vulnerability(id="GHSA-c", summary="", fixed_versions=["9.0"]),
                    dependency=Dependency(name="jinja2", version="3.1.2"),
                    status=VulnerabilityStatus.NOT_AFFECTED,
                ),
            ]
        )
        self.assertEqual(
            [(a.identifier, a.patched_versions) for a in advisories],
            [("GHSA-a", "3.1.3"), ("GHSA-b", "")],
        )

    def test_calculate_updates_takes_highest_fix_across_advisories(self) -> None:
        inventory = DependencyInventory(dependencies=[Dependency(name="jinja2", version="3.1.2")])
        advisories = [
            Advisory(identifier="GHSA-a", package="jinja2", patched_versions="3.1.4"),
            Advisory(identifier="GHSA-b", package="Jinja2", patched_versions="3.1.3"),
        ]
        updates = DependencyFixEngine.calculate_updates(inventory, advisories)
        self.assertEqual(updates["jinja2"]["new_version"], "3.1.4")

    def test_use_case_reports_failed_lookup_and_offline_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            with open(os.path.join(temp_dir, "requirements.txt"), "w", encoding="utf-8") as f:
                f.write("requests>=2.0\n")
            deps = [Dependency(name="requests", version="2.32.3", version_constraint=">=2.0")]

            failing = _stubbed_use_case(deps, [])
            failing.vulnerabilities_use_case = mock.Mock(
                execute=mock.Mock(side_effect=VulnerabilityLookupError("OSV is unreachable"))
            )
            res = failing.execute(temp_dir, dry_run=True)
            self.assertEqual(len(res["errors"]), 1)
            self.assertIn("OSV is unreachable", res["errors"][0])
            self.assertEqual(res["fixes_count"], 1)  # lockfile pinning still happens

            offline = _stubbed_use_case(deps, [])
            offline.vulnerabilities_use_case = mock.Mock(
                execute=lambda _p: {"matches": [], "uncached_packages": ["requests"]}
            )
            res = offline.execute(temp_dir, dry_run=True)
            self.assertEqual(res["errors"], [])
            self.assertIn("requests", res["warnings"][0])

    def test_parse_github_remote(self) -> None:
        self.assertEqual(parse_github_remote("git@github.com:org/toolkit.git"), ("org", "toolkit"))
        self.assertEqual(parse_github_remote("https://github.com/org/digit"), ("org", "digit"))
        self.assertEqual(parse_github_remote("https://gitlab.com/org/repo.git"), ("", ""))

    def test_cli_fix_command(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            req_path = os.path.join(temp_dir, "requirements.txt")
            with open(req_path, "w", encoding="utf-8") as f:
                f.write("requests>=2.0.0\n")

            self.assertEqual(run_fix_command([temp_dir, "--dry-run"]), 0)
            self.assertEqual(run_cli(["fix", temp_dir]), 0)
            # No lockfile and no advisory: nothing is guessed.
            with open(req_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "requests>=2.0.0\n")

            self.assertEqual(run_fix_command([os.path.join(temp_dir, "missing")]), 1)


def _affected(name: str, version: str, fixed: list[str], vuln_id: str) -> VulnerabilityMatch:
    return VulnerabilityMatch(
        vulnerability=Vulnerability(
            id=vuln_id, summary="", affected_package=name, fixed_versions=fixed
        ),
        dependency=Dependency(name=name, version=version),
        status=VulnerabilityStatus.AFFECTED,
    )


def _stubbed_use_case(
    deps: list[Dependency], matches: list[VulnerabilityMatch]
) -> FixDependenciesUseCase:
    use_case = FixDependenciesUseCase()
    use_case.dependencies_use_case = mock.Mock(
        execute=lambda _p: {"inventory": DependencyInventory(dependencies=deps)}
    )
    use_case.vulnerabilities_use_case = mock.Mock(execute=lambda _p: {"matches": matches})
    return use_case


if __name__ == "__main__":
    unittest.main()
