"""Dependency Fixer and Version Bumping Engine.

Safely updates vulnerable, unpinned, and policy-violating dependency versions
in requirements.txt, pyproject.toml, and package.json.
"""

import json
import re
from dataclasses import dataclass
from typing import Any

from python_hunter.domain.dependencies.models import DependencyInventory
from python_hunter.domain.dependencies.normalization import normalize_package_name
from python_hunter.domain.dependencies.remediation_engine import RemediationEngine
from python_hunter.domain.dependencies.semver_engine import SemVerEngine
from python_hunter.domain.dependencies.vulnerability_intel import Advisory


@dataclass
class DependencyFixResult:
    """Outcome of an automated dependency fix operation."""

    file_path: str
    package_name: str
    old_version: str
    new_version: str
    reason: str
    applied: bool = True


class DependencyFixEngine:
    """Engine for applying targeted version bumps to project dependency manifests."""

    # Default baseline recommended stable versions for unpinned common packages
    @classmethod
    def calculate_updates(
        cls,
        inventory: DependencyInventory,
        advisories: list[Advisory] | None = None,
        fix_unpinned: bool = True,
        fix_vulnerabilities: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """Calculate necessary version bumps across inventory dependencies."""
        updates: dict[str, dict[str, Any]] = {}
        adv_by_pkg: dict[str, list[Advisory]] = {}

        if advisories:
            for adv in advisories:
                norm = normalize_package_name(adv.package)
                adv_by_pkg.setdefault(norm, []).append(adv)

        for dep in inventory.dependencies:
            norm_name = dep.normalized_name
            curr_ver = dep.version or dep.version_constraint or ""

            # 1. Check for vulnerabilities with available patches
            # A package can have several advisories with different fixes: take the highest
            # fixed version so one upgrade clears all of them.
            if fix_vulnerabilities and norm_name in adv_by_pkg:
                for adv in adv_by_pkg[norm_name]:
                    rec = RemediationEngine.generate_recommendation(dep, adv)
                    if rec.action != "UPGRADE" or not rec.recommended_version:
                        continue
                    chosen = updates.get(norm_name)
                    if (
                        chosen
                        and SemVerEngine.compare_versions(
                            rec.recommended_version, chosen["new_version"]
                        )
                        <= 0
                    ):
                        continue
                    updates[norm_name] = {
                        "package_name": dep.name,
                        "old_version": curr_ver,
                        "new_version": rec.recommended_version,
                        "reason": rec.reason,
                        "manifest_path": dep.manifest_path,
                    }

            # 2. Pin broad constraints ("requests>=2.0", "^1.2", bare names) to the version the
            # project actually resolves, as recorded in a lockfile. Without a resolved version
            # there is no safe pin: the floor of the range would downgrade most installs, and a
            # built-in "known good" list goes stale and can pin a release with known advisories.
            if norm_name not in updates and fix_unpinned and dep.version:
                constraint = dep.version_constraint.strip()
                is_broad = (
                    not constraint or constraint == "*" or constraint.startswith((">", "^", "~"))
                )
                if is_broad and not constraint.startswith("~="):
                    updates[norm_name] = {
                        "package_name": dep.name,
                        "old_version": constraint or "unpinned",
                        "new_version": dep.version,
                        "reason": f"Pin unconstrained dependency '{dep.name}' to its resolved version {dep.version}.",
                        "manifest_path": dep.manifest_path,
                    }

        return updates

    @classmethod
    def fix_requirements_txt(
        cls,
        content: str,
        updates: dict[str, dict[str, Any]],
    ) -> tuple[str, list[DependencyFixResult]]:
        """Safely updates package versions in requirements.txt preserving comments and whitespace."""
        new_lines: list[str] = []
        applied_fixes: list[DependencyFixResult] = []

        for line in content.splitlines(keepends=True):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                new_lines.append(line)
                continue

            # Parse package name from requirement line
            match = re.match(r"^([A-Za-z0-9_.\-]+)(.*)$", stripped)
            if not match:
                new_lines.append(line)
                continue

            raw_pkg, rest = match.groups()
            norm = normalize_package_name(raw_pkg)

            if norm in updates:
                upd = updates[norm]
                target_ver = upd["new_version"]

                # Extract trailing comments if any
                comment = ""
                if " #" in line:
                    comment = " #" + line.split(" #", 1)[1].rstrip("\r\n")
                    rest = rest.split(" #", 1)[0]

                # Keep extras ("requests[socks]") and environment markers ("; python_version...")
                # so pinning a version never changes what gets installed or where.
                extras_match = re.match(r"\s*(\[[^\]]*\])", rest)
                extras = extras_match.group(1) if extras_match else ""
                marker = ""
                if ";" in rest:
                    marker = "; " + rest.split(";", 1)[1].strip()

                ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                new_line = f"{raw_pkg}{extras}=={target_ver}{marker}{comment}{ending}"
                new_lines.append(new_line)

                applied_fixes.append(
                    DependencyFixResult(
                        file_path="requirements.txt",
                        package_name=raw_pkg,
                        old_version=upd["old_version"],
                        new_version=target_ver,
                        reason=upd["reason"],
                    )
                )
            else:
                new_lines.append(line)

        return "".join(new_lines), applied_fixes

    @classmethod
    def fix_pyproject_toml(
        cls,
        content: str,
        updates: dict[str, dict[str, Any]],
    ) -> tuple[str, list[DependencyFixResult]]:
        """Safely updates package constraints in pyproject.toml string entries."""
        new_content = content
        applied_fixes: list[DependencyFixResult] = []

        for upd in updates.values():
            pkg_name = upd["package_name"]
            target_ver = upd["new_version"]

            # Match a PEP 621 dependency string: "requests>=2.0.0", "requests[socks]==2.0",
            # "requests>=2; python_version>'3.8'". Extras and markers are kept.
            pep621_pattern = (
                rf'(["\']){re.escape(pkg_name)}(\[[^\]"\']*\])?'
                rf'\s*(?:[<>=!~^][^;"\']*)?(\s*;(?:(?!\1)[^\n])*)?(\1)'
            )

            def _pep621_repl(
                m: re.Match[str], pkg_name: str = pkg_name, target_ver: str = target_ver
            ) -> str:
                quote = m.group(1)
                extras = m.group(2) or ""
                marker = m.group(3) or ""
                return f"{quote}{pkg_name}{extras}=={target_ver}{marker}{quote}"

            if re.search(pep621_pattern, new_content, re.IGNORECASE):
                new_content = re.sub(pep621_pattern, _pep621_repl, new_content, flags=re.IGNORECASE)
                applied_fixes.append(
                    DependencyFixResult(
                        file_path="pyproject.toml",
                        package_name=pkg_name,
                        old_version=upd["old_version"],
                        new_version=target_ver,
                        reason=upd["reason"],
                    )
                )
                continue

            # Match Poetry tool dependencies: requests = "^2.0.0"
            # Anchored to the start of a line so "grequests" is not rewritten when fixing "requests".
            poetry_pattern = rf'(?m)(^\s*{re.escape(pkg_name)}\s*=\s*)(["\'])[^"\']*(["\'])'

            def _poetry_repl(m: re.Match[str], target_ver: str = target_ver) -> str:
                return f'{m.group(1)}"{target_ver}"'

            if re.search(poetry_pattern, new_content, re.IGNORECASE):
                new_content = re.sub(poetry_pattern, _poetry_repl, new_content, flags=re.IGNORECASE)
                applied_fixes.append(
                    DependencyFixResult(
                        file_path="pyproject.toml",
                        package_name=pkg_name,
                        old_version=upd["old_version"],
                        new_version=target_ver,
                        reason=upd["reason"],
                    )
                )

        return new_content, applied_fixes

    @classmethod
    def fix_package_json(
        cls,
        content: str,
        updates: dict[str, dict[str, Any]],
    ) -> tuple[str, list[DependencyFixResult]]:
        """Safely updates dependency versions in package.json preserving json structure."""
        applied_fixes: list[DependencyFixResult] = []
        try:
            data = json.loads(content)
        except Exception:
            return content, []

        modified = False
        for sec in ("dependencies", "devDependencies", "peerDependencies"):
            if sec in data and isinstance(data[sec], dict):
                for pkg, old_val in list(data[sec].items()):
                    norm = normalize_package_name(pkg)
                    if norm in updates:
                        upd = updates[norm]
                        target_ver = upd["new_version"]
                        data[sec][pkg] = target_ver
                        modified = True
                        applied_fixes.append(
                            DependencyFixResult(
                                file_path="package.json",
                                package_name=pkg,
                                old_version=str(old_val),
                                new_version=target_ver,
                                reason=upd["reason"],
                            )
                        )

        if modified:
            return json.dumps(data, indent=2) + "\n", applied_fixes
        return content, []
