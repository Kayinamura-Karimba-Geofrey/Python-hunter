"""CLI Command Handler for Automated Dependency Fixes and Version Bumping."""

import argparse
import json
import sys

from python_hunter.application.use_cases.fix_dependencies import FixDependenciesUseCase


def register_fix_command(subparsers: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    """Register the fix command."""
    parser = subparsers.add_parser(
        "fix", help="Automatically bump and pin vulnerable or unconstrained dependencies"
    )
    _configure_parser(parser)


def _configure_parser(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Target project directory or repository (default: .)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview proposed dependency updates without writing changes to disk",
    )
    parser.add_argument(
        "--unpinned-only",
        action="store_true",
        help="Only pin unconstrained or broad dependencies",
    )
    parser.add_argument(
        "--vulns-only",
        action="store_true",
        help="Only fix dependencies matching known vulnerability advisories",
    )
    parser.add_argument(
        "--create-pr",
        action="store_true",
        help="Commit changes, push remediation branch, and open a GitHub Pull Request",
    )
    parser.add_argument(
        "--branch",
        default="",
        help="Target base Git branch for Pull Request (default: main)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use only cached vulnerability records instead of querying OSV (also PYH_OFFLINE=1)",
    )
    parser.add_argument(
        "--format",
        choices=["terminal", "json"],
        default="terminal",
        help="Output display format (default: terminal)",
    )


def run_fix_command(args: list[str] | argparse.Namespace) -> int:
    """Execute python-hunter fix command."""
    if isinstance(args, argparse.Namespace):
        parsed_args = args
    else:
        parser = argparse.ArgumentParser(
            prog="python-hunter fix",
            description="Automatically update vulnerable, unpinned, and policy-violating dependency versions.",
        )
        _configure_parser(parser)
        try:
            parsed_args = parser.parse_args(args)
        except SystemExit as e:
            return int(e.code) if isinstance(e.code, int) else 0

    try:
        use_case = FixDependenciesUseCase(offline=True if parsed_args.offline else None)
        fix_unpinned = not parsed_args.vulns_only
        fix_vulns = not parsed_args.unpinned_only

        result = use_case.execute(
            target_path=parsed_args.target,
            dry_run=parsed_args.dry_run,
            fix_unpinned=fix_unpinned,
            fix_vulnerabilities=fix_vulns,
            create_pr=parsed_args.create_pr,
            branch=parsed_args.branch,
        )

        exit_code = 1 if result.get("errors") else 0

        if parsed_args.format == "json":
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
            return exit_code

        # Terminal output
        prefix = "[DRY RUN] " if parsed_args.dry_run else ""
        sys.stdout.write("==========================================================\n")
        sys.stdout.write(f" Python Hunter {prefix}Automated Dependency Remediation\n")
        sys.stdout.write("==========================================================\n")
        sys.stdout.write(f"Target Path            : {parsed_args.target}\n")
        sys.stdout.write(f"Manifests Modified     : {len(result['files_modified'])}\n")
        sys.stdout.write(f"Dependencies Bumped    : {result['fixes_count']}\n")
        sys.stdout.write("==========================================================\n\n")

        for warning in result.get("warnings", []):
            sys.stderr.write(f"Warning: {warning}\n")
        for err in result.get("errors", []):
            sys.stderr.write(f"Error: {err}\n")

        if not result["fixes"]:
            sys.stdout.write(
                "No automatic fixes available. Unpinned dependencies are only pinned when a lockfile "
                "records their resolved version.\n"
            )
            return exit_code

        for fx in result["fixes"]:
            arrow = f"{fx['old_version']} ➔ {fx['new_version']}"
            sys.stdout.write(f" • [{fx['file_path']}] {fx['package_name']}: {arrow}\n")
            sys.stdout.write(f"   Reason: {fx['reason']}\n")

        if result.get("pr_url"):
            sys.stdout.write(f"\n[✓] Automated Remediation PR: {result['pr_url']}\n")
        elif result.get("pr_branch"):
            sys.stdout.write(f"\n[✓] Created remediation branch: {result['pr_branch']}\n")

        return exit_code
    except Exception as e:
        sys.stderr.write(f"Error executing dependency fixes: {e}\n")
        return 1
