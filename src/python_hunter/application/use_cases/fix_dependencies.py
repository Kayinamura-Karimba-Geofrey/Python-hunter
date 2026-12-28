"""Fix Dependencies Application Use Case.

Orchestrates automated dependency version bumping, manifest updating, and Pull Request creation.
"""

import json
import os
import shutil
import subprocess
import time
from collections.abc import Callable
from dataclasses import asdict
from typing import Any, cast

from python_hunter.application.use_cases.analyze_dependencies import AnalyzeDependenciesUseCase
from python_hunter.application.use_cases.analyze_vulnerabilities import (
    AnalyzeVulnerabilitiesUseCase,
)
from python_hunter.domain.dependencies.fixer import DependencyFixEngine, DependencyFixResult
from python_hunter.domain.dependencies.models import DependencyInventory
from python_hunter.domain.dependencies.semver_engine import SemVerEngine
from python_hunter.domain.dependencies.vulnerability_intel import Advisory
from python_hunter.domain.vulnerabilities.models import VulnerabilityMatch, VulnerabilityStatus
from python_hunter.domain.vulnerabilities.providers.base import VulnerabilityLookupError


def advisories_from_matches(matches: list[VulnerabilityMatch]) -> list[Advisory]:
    """Turn affected vulnerability matches into advisories carrying a real fixed version.

    For each match the patched version is the lowest fixed version above the installed
    one, as published by the advisory source. Matches with no published fix are kept
    without a patched version, so they are reported for mitigation instead of upgraded.
    """
    advisories: list[Advisory] = []
    for match in matches:
        if match.status != VulnerabilityStatus.AFFECTED:
            continue
        vuln = match.vulnerability
        current = match.dependency.version or "0.0.0"
        newer = [v for v in vuln.fixed_versions if SemVerEngine.compare_versions(v, current) > 0]
        patched = min(newer, key=SemVerEngine.parse_version_tuple) if newer else ""
        advisories.append(
            Advisory(
                identifier=vuln.id,
                package=match.dependency.name,
                patched_versions=patched,
                severity=vuln.severity.value
                if hasattr(vuln.severity, "value")
                else str(vuln.severity),
                description=vuln.summary,
            )
        )
    return advisories


_SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv"})

_MANIFEST_FIXERS: dict[
    str, Callable[[str, dict[str, dict[str, Any]]], tuple[str, list[DependencyFixResult]]]
] = {
    "requirements.txt": DependencyFixEngine.fix_requirements_txt,
    "pyproject.toml": DependencyFixEngine.fix_pyproject_toml,
    "package.json": DependencyFixEngine.fix_package_json,
}


def _git(args: list[str], cwd: str) -> subprocess.CompletedProcess[str]:
    """Run git with a fixed argument list (no shell) and capture its output."""
    git = shutil.which("git") or "git"
    return subprocess.run([git, *args], cwd=cwd, capture_output=True, text=True, check=False)  # noqa: S603


def parse_github_remote(url: str) -> tuple[str, str]:
    """Return (owner, repo) for a github.com remote URL, or empty strings for anything else."""
    if "github.com" not in url:
        return "", ""
    path = url.split("github.com", 1)[1].strip(":/").removesuffix("/").removesuffix(".git")
    parts = path.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return "", ""
    return parts[0], parts[1]


class FixDependenciesUseCase:
    """Orchestrates automated dependency version updates and GitHub remediation PR generation."""

    def __init__(self, offline: bool | None = None) -> None:
        self.dependencies_use_case = AnalyzeDependenciesUseCase()
        self.vulnerabilities_use_case = AnalyzeVulnerabilitiesUseCase(offline=offline)

    def execute(
        self,
        target_path: str,
        dry_run: bool = False,
        fix_unpinned: bool = True,
        fix_vulnerabilities: bool = True,
        create_pr: bool = False,
        branch: str = "",
    ) -> dict[str, Any]:
        """Execute automated dependency fixes across target workspace manifests."""
        # Never fall back to another directory: a mistyped path must not edit the current one.
        if not os.path.isdir(target_path):
            raise FileNotFoundError(f"Target directory not found: {target_path}")
        root_path = target_path

        # 1. Analyze dependencies and vulnerabilities
        dep_res = self.dependencies_use_case.execute(root_path)
        inventory: DependencyInventory = dep_res["inventory"]  # type: ignore

        errors: list[str] = []
        warnings: list[str] = []
        for path in cast(list[str], dep_res.get("unparsed_manifests", [])):
            errors.append(f"could not parse {path}, its dependencies were not checked")
        advisories: list[Advisory] = []
        if fix_vulnerabilities:
            try:
                vuln_res = self.vulnerabilities_use_case.execute(root_path)
                advisories = advisories_from_matches(vuln_res.get("matches", []))
                for name in vuln_res.get("uncached_packages", []):
                    warnings.append(f"{name}: not in the offline vulnerability cache, not checked")
            except VulnerabilityLookupError as exc:
                errors.append(f"vulnerability lookup failed, no security upgrades applied: {exc}")

        # 2. Calculate updates
        updates = DependencyFixEngine.calculate_updates(
            inventory=inventory,
            advisories=advisories,
            fix_unpinned=fix_unpinned,
            fix_vulnerabilities=fix_vulnerabilities,
        )

        all_fixes: list[DependencyFixResult] = []
        files_modified: list[str] = []

        # 3. Apply updates to manifests in workspace
        for root, dirs, files in os.walk(root_path):
            # Prune VCS, cache and environment directories by name, not by substring of the path.
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]

            for fname in files:
                fixer = _MANIFEST_FIXERS.get(fname)
                if fixer is None:
                    continue
                fpath = os.path.join(root, fname)
                rel_path = os.path.relpath(fpath, root_path)
                try:
                    with open(fpath, encoding="utf-8") as f:
                        content = f.read()
                    new_content, applied = fixer(content, updates)
                    if not applied:
                        continue
                    for fix in applied:
                        fix.file_path = rel_path
                    if not dry_run:
                        with open(fpath, "w", encoding="utf-8") as f:
                            f.write(new_content)
                    all_fixes.extend(applied)
                    files_modified.append(rel_path)
                except (OSError, UnicodeDecodeError) as exc:
                    errors.append(f"could not update {rel_path}: {exc}")

        # 4. Optional Pull Request generation
        pr_url: str | None = None
        pr_branch: str | None = None

        if create_pr and files_modified and not dry_run:
            pr_url, pr_branch = self._create_remediation_pr(
                root_path, all_fixes, files_modified, base_branch=branch
            )

        return {
            "fixes_count": len(all_fixes),
            "files_modified": sorted(set(files_modified)),
            "fixes": [asdict(f) for f in all_fixes],
            "dry_run": dry_run,
            "pr_url": pr_url,
            "pr_branch": pr_branch,
            "errors": errors,
            "warnings": warnings,
        }

    @staticmethod
    def _create_remediation_pr(
        local_path: str,
        fixes: list[DependencyFixResult],
        files_modified: list[str],
        base_branch: str = "",
    ) -> tuple[str | None, str]:
        """Commit changes and open an automated remediation Pull Request."""
        ts = int(time.time())
        pr_branch = f"fix/dependencies-{ts}"
        base = base_branch or "main"

        # Identity is passed per command so the user's repository config is left untouched.
        identity = [
            "-c",
            "user.name=Python Hunter Security",
            "-c",
            "user.email=security@python-hunter.local",
        ]
        _git(["checkout", "-b", pr_branch], local_path)
        _git(["add", "--", *files_modified], local_path)

        commit_msg = f"chore(deps): bump and pin {len(fixes)} dependencies\n\nAutomated remediation by Python Hunter"
        commit_res = _git([*identity, "commit", "-m", commit_msg], local_path)
        if commit_res.returncode != 0:
            raise RuntimeError(f"git commit failed: {commit_res.stderr.strip()}")

        push_res = _git(["push", "-u", "origin", pr_branch], local_path)
        if push_res.returncode != 0:
            raise RuntimeError(f"git push failed: {push_res.stderr.strip()}")

        pr_url = None
        if push_res.returncode == 0:
            # Check for GitHub token to open PR via GitHub API
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            origin_url = _git(["remote", "get-url", "origin"], local_path).stdout.strip()
            owner, repo = parse_github_remote(origin_url)

            if token and owner and repo:
                try:
                    import urllib.request

                    body_items = [
                        f"- `{fx.package_name}`: bumped `{fx.old_version}` -> `{fx.new_version}` ({fx.reason})"
                        for fx in fixes
                    ]
                    payload = {
                        "title": "chore(deps): automated security dependency updates",
                        "body": "## Python Hunter Dependency Remediation\n\n"
                        + "\n".join(body_items),
                        "head": pr_branch,
                        "base": base,
                    }
                    req = urllib.request.Request(
                        f"https://api.github.com/repos/{owner}/{repo}/pulls",
                        data=json.dumps(payload).encode("utf-8"),
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Accept": "application/vnd.github.v3+json",
                            "User-Agent": "Python-Hunter-Security",
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - fixed https URL
                        pr_data = json.loads(resp.read().decode("utf-8"))
                        pr_url = pr_data.get("html_url")
                except (OSError, ValueError):
                    pr_url = f"https://github.com/{owner}/{repo}/compare/{base}...{pr_branch}"
            elif owner and repo:
                pr_url = f"https://github.com/{owner}/{repo}/compare/{base}...{pr_branch}"

        return pr_url, pr_branch
