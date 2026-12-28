"""CLI Bootstrap Interface for Python Hunter."""

import argparse
import os
import sys
from collections.abc import Callable
from typing import NoReturn

from python_hunter import __version__
from python_hunter.infrastructure.config.settings import Settings
from python_hunter.interfaces.cli.commands.analyze import run_analyze_command
from python_hunter.interfaces.cli.commands.analyze_ast import run_analyze_ast_command
from python_hunter.interfaces.cli.commands.attack_paths import (
    handle_attack_paths_command,
    register_attack_paths_command,
)
from python_hunter.interfaces.cli.commands.callgraph import (
    register_callgraph_subcommand,
    run_callgraph_command,
)
from python_hunter.interfaces.cli.commands.ci import run_ci_command
from python_hunter.interfaces.cli.commands.clean import register_clean_command, run_clean_command
from python_hunter.interfaces.cli.commands.dependencies import (
    register_dependencies_command,
    run_dependencies_command,
)
from python_hunter.interfaces.cli.commands.diagnostics import (
    register_diagnostics_command,
    run_diagnostics_command,
)
from python_hunter.interfaces.cli.commands.discover import run_discover_command
from python_hunter.interfaces.cli.commands.fix import (
    register_fix_command,
    run_fix_command,
)
from python_hunter.interfaces.cli.commands.git import (
    register_git_subcommand,
    run_git_command,
)
from python_hunter.interfaces.cli.commands.github import register_github_command, run_github_command
from python_hunter.interfaces.cli.commands.governance import register_org_command, run_org_command
from python_hunter.interfaces.cli.commands.integrations import (
    register_integrations_command,
    run_integrations_command,
)
from python_hunter.interfaces.cli.commands.intelligence import (
    register_intelligence_commands,
    run_intelligence_command,
    run_posture_command,
    run_remediation_command,
    run_trends_command,
)
from python_hunter.interfaces.cli.commands.languages import (
    handle_languages_command,
    register_languages_command,
)
from python_hunter.interfaces.cli.commands.lsp import (
    register_lsp_command,
    run_lsp_command,
)
from python_hunter.interfaces.cli.commands.operations import (
    register_operations_commands,
    run_alerts_command,
    run_health_command,
    run_incidents_command,
    run_jobs_command,
    run_monitor_command,
)
from python_hunter.interfaces.cli.commands.report import (
    register_report_command,
    run_report_command,
)
from python_hunter.interfaces.cli.commands.rules import (
    run_rules_info_command,
    run_rules_list_command,
)
from python_hunter.interfaces.cli.commands.sbom import (
    register_sbom_command,
    run_sbom_command,
)
from python_hunter.interfaces.cli.commands.scan import register_scan_command, run_scan_command
from python_hunter.interfaces.cli.commands.secrets import run_workspace_secrets_command
from python_hunter.interfaces.cli.commands.taint import (
    register_taint_subcommand,
    run_taint_command,
)
from python_hunter.interfaces.cli.commands.tui import (
    register_tui_command,
    run_tui_command,
)
from python_hunter.interfaces.cli.commands.verify import (
    handle_verify_command,
    register_verify_command,
)
from python_hunter.interfaces.cli.commands.vulnerabilities import (
    register_vulnerabilities_subcommand,
    run_vulnerabilities_command,
)

HANDLERS: dict[str, Callable[[argparse.Namespace], int]] = {
    "scan": run_scan_command,
    "dependencies": run_dependencies_command,
    "sbom": run_sbom_command,
    "report": run_report_command,
    "fix": run_fix_command,
    "tui": run_tui_command,
    "lsp": run_lsp_command,
    "diagnostics": run_diagnostics_command,
    "vulnerabilities": run_vulnerabilities_command,
    "clean": run_clean_command,
    "github": run_github_command,
    "intelligence": run_intelligence_command,
    "posture": run_posture_command,
    "remediation": run_remediation_command,
    "trends": run_trends_command,
    "monitor": run_monitor_command,
    "alerts": run_alerts_command,
    "incidents": run_incidents_command,
    "jobs": run_jobs_command,
    "health": run_health_command,
    "org": run_org_command,
    "integrations": run_integrations_command,
}

# These report on an in-memory platform that starts empty on every run, or on integrations
# that contact no service, so their output does not describe anything real yet.
EXPERIMENTAL_COMMANDS = frozenset(
    {
        "alerts",
        "github",
        "health",
        "incidents",
        "integrations",
        "intelligence",
        "jobs",
        "monitor",
        "org",
        "posture",
        "remediation",
        "trends",
    }
)


def experimental_enabled() -> bool:
    """PYH_EXPERIMENTAL=1 makes the simulated platform commands available."""
    return os.environ.get("PYH_EXPERIMENTAL", "").strip().lower() in ("1", "true", "yes", "on")


def create_parser() -> argparse.ArgumentParser:
    """Construct the main CLI command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="python-hunter",
        description="Python Hunter — Enterprise Security & Code Intelligence Platform",
    )
    parser.add_argument(
        "-v", "--version", action="store_true", help="Show Python Hunter version and exit"
    )

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # Command: version
    subparsers.add_parser("version", help="Show Python Hunter system version details")

    # Command: config
    subparsers.add_parser("config", help="Validate and print current application configuration")

    # Command: discover
    disc_parser = subparsers.add_parser(
        "discover", help="Discover and classify local Python project structure"
    )
    disc_parser.add_argument(
        "target", nargs="?", default=".", help="Target directory or Python file to discover"
    )
    disc_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output display format (text or json)",
    )

    # Command: analyze-ast
    ast_parser = subparsers.add_parser(
        "analyze-ast", help="Execute AST parsing and structural analysis on target project"
    )
    ast_parser.add_argument(
        "target", nargs="?", default=".", help="Target directory or Python file to analyze"
    )
    ast_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output display format (text or json)",
    )

    # Command: analyze
    sec_parser = subparsers.add_parser(
        "analyze", help="Execute unified security analysis, risk scoring, and report generation"
    )
    sec_parser.add_argument(
        "target", nargs="?", default=".", help="Target directory or Python file to analyze"
    )
    sec_parser.add_argument(
        "--format",
        choices=["text", "terminal", "json", "sarif", "markdown", "md", "html", "csv"],
        default="terminal",
        help="Output format (terminal, json, sarif, markdown, html, csv)",
    )
    sec_parser.add_argument(
        "--severity", help="Filter findings by minimum severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)"
    )
    sec_parser.add_argument("--category", help="Filter findings by security category")
    sec_parser.add_argument("--component", help="Filter findings by component/module name")
    sec_parser.add_argument(
        "--status",
        help="Filter findings by lifecycle state (NEW, EXISTING, RESOLVED, REOPENED, SUPPRESSED)",
    )
    sec_parser.add_argument(
        "--confidence", help="Filter findings by confidence level (HIGH, MEDIUM, LOW)"
    )
    sec_parser.add_argument(
        "--sort",
        choices=["risk", "severity", "confidence", "file"],
        default="risk",
        help="Sort findings by field",
    )
    sec_parser.add_argument("--limit", type=int, help="Limit maximum returned findings")
    sec_parser.add_argument("-o", "--output", help="Write report output to specified file path")
    sec_parser.add_argument(
        "--details",
        action="store_true",
        help="Display full evidence, attack paths, and remediation details",
    )
    sec_parser.add_argument(
        "--explain-flow",
        action="store_true",
        help="Explain step-by-step interprocedural dataflow propagation",
    )
    sec_parser.add_argument(
        "--show-trace", action="store_true", help="Show exact source -> intermediate -> sink trace"
    )
    sec_parser.add_argument(
        "--analysis-depth",
        type=int,
        default=10,
        help="Maximum interprocedural call graph search depth",
    )
    sec_parser.add_argument(
        "--max-paths", type=int, default=100, help="Maximum interprocedural paths to analyze"
    )
    sec_parser.add_argument(
        "--max-call-depth", type=int, default=10, help="Maximum recursion/call depth limit"
    )
    sec_parser.add_argument(
        "--dependencies",
        action="store_true",
        help="Perform Software Composition Analysis (SCA) dependency scan",
    )
    sec_parser.add_argument(
        "--dependencies-tree", action="store_true", help="Display ascii dependency tree graph"
    )
    sec_parser.add_argument(
        "--vulnerabilities",
        action="store_true",
        help="Display vulnerable dependencies and reachability traces",
    )
    sec_parser.add_argument(
        "--quiet", action="store_true", help="Output concise status summary only"
    )
    sec_parser.add_argument(
        "--verbose",
        action="store_true",
        help="Display analyzer timing and health execution metrics",
    )
    sec_parser.add_argument(
        "--no-redact", action="store_true", help="Disable automatic secret redaction"
    )

    # Command: ci
    ci_p = subparsers.add_parser(
        "ci", help="Run CI pipeline security analysis, baseline evaluation, and artifact generation"
    )
    ci_p.add_argument("target", nargs="?", default=".", help="Target directory to analyze")
    ci_p.add_argument(
        "--output-dir",
        default=".",
        help="Directory to save report artifacts (report.json, report.sarif, report.md)",
    )
    ci_p.add_argument(
        "--no-artifacts", action="store_true", help="Disable report artifact files export"
    )
    ci_p.add_argument("--quiet", action="store_true", help="Output concise status summary only")
    ci_p.add_argument(
        "--verbose", action="store_true", help="Display execution timing and health metrics"
    )
    ci_p.add_argument("--no-redact", action="store_true", help="Disable secret redaction")

    # Command: gate
    gate_p = subparsers.add_parser("gate", help="Evaluate CI/CD security gate policy")
    gate_p.add_argument("target", nargs="?", default=".", help="Target directory to evaluate")

    # Command: baseline
    base_p = subparsers.add_parser("baseline", help="Manage baseline finding snapshots")
    base_sub = base_p.add_subparsers(dest="baseline_action", help="Baseline actions")
    create_b = base_sub.add_parser("create", help="Create baseline snapshot")
    create_b.add_argument("target", nargs="?", default=".", help="Target path")
    create_b.add_argument("--output", default="pyh_baseline.json", help="Output baseline file path")

    # Command: diff
    diff_p = subparsers.add_parser("diff", help="Diff two scan output JSON files")
    diff_p.add_argument("old_scan", help="Path to previous scan JSON file")
    diff_p.add_argument("new_scan", help="Path to current scan JSON file")

    # Command: rules
    rules_parser = subparsers.add_parser("rules", help="Manage security rules taxonomy")
    rules_sub = rules_parser.add_subparsers(dest="rules_action", help="Rule actions")
    rules_sub.add_parser("list", help="List all registered security rules")
    rules_info_p = rules_sub.add_parser("info", help="View details of a specific security rule")
    rules_info_p.add_argument("rule_id", help="Security rule ID (e.g. PYH-AST-001)")

    # Command: secrets
    sec_secrets_parser = subparsers.add_parser(
        "secrets", help="Scan for exposed secrets and credentials"
    )
    sec_secrets_parser.add_argument(
        "target", nargs="?", default=".", help="Target directory or file to scan for secrets"
    )
    sec_secrets_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output display format (text or json)",
    )

    # Command: dependencies
    register_dependencies_command(subparsers)

    # Command: vulnerabilities
    register_vulnerabilities_subcommand(subparsers)

    # Command: git
    register_git_subcommand(subparsers)

    if experimental_enabled():
        register_github_command(subparsers)

    # Command: taint
    register_taint_subcommand(subparsers)

    # Command: callgraph
    register_callgraph_subcommand(subparsers)

    # Command: languages
    register_languages_command(subparsers)

    # Command: attack-paths
    register_attack_paths_command(subparsers)

    # Command: verify
    register_verify_command(subparsers)

    # Command: explain
    explain_p = subparsers.add_parser(
        "explain",
        help="Explain step-by-step security dataflow evidence and exploitability proof for a finding",
    )
    explain_p.add_argument(
        "finding_id", nargs="?", default=None, help="Finding ID or vulnerability type to explain"
    )
    explain_p.add_argument("--target", default=".", help="Target project path")

    register_scan_command(subparsers)
    register_clean_command(subparsers)
    if experimental_enabled():
        register_intelligence_commands(subparsers)
        register_operations_commands(subparsers)
        register_org_command(subparsers)
        register_integrations_command(subparsers)

    # Command: sbom
    register_sbom_command(subparsers)

    # Command: report
    register_report_command(subparsers)

    # Command: fix
    register_fix_command(subparsers)

    # Command: tui
    register_tui_command(subparsers)

    # Command: lsp
    register_lsp_command(subparsers)

    # Command: diagnostics
    register_diagnostics_command(subparsers)

    return parser


def run_cli(args: list[str] | None = None) -> int:
    """Run CLI execution flow."""
    args = sys.argv[1:] if args is None else args
    if args and args[0] in EXPERIMENTAL_COMMANDS:
        if not experimental_enabled():
            sys.stderr.write(
                f"Error: '{args[0]}' is not implemented yet; its output is simulated. "
                "Set PYH_EXPERIMENTAL=1 to run it anyway.\n"
            )
            return 2
        sys.stderr.write(f"Warning: '{args[0]}' is experimental; its output is simulated.\n")

    parser = create_parser()
    try:
        parsed_args = parser.parse_args(args)
    except SystemExit as e:
        return int(e.code) if isinstance(e.code, int) else 0

    if parsed_args.version or parsed_args.command == "version":
        sys.stdout.write(f"Python Hunter version {__version__} (Python {sys.version.split()[0]})\n")
        return 0

    if parsed_args.command == "config":
        try:
            settings = Settings.load_from_env()
            sys.stdout.write("--- Python Hunter Configuration ---\n")
            sys.stdout.write(f"Environment: {settings.app.env}\n")
            sys.stdout.write(f"Log Level: {settings.log.level} (Format: {settings.log.format})\n")
            sys.stdout.write(f"Max Scan File Size: {settings.scan.max_file_size_mb} MB\n")
            sys.stdout.write(f"Scan Timeout: {settings.scan.timeout_seconds} s\n")
            sys.stdout.write(f"Min Severity Threshold: {settings.scan.min_severity}\n")
            return 0
        except Exception as e:
            sys.stderr.write(f"Error loading configuration: {e}\n")
            return 1

    if parsed_args.command == "discover":
        return run_discover_command(parsed_args.target, output_format=parsed_args.format)

    if parsed_args.command == "analyze-ast":
        return run_analyze_ast_command(parsed_args.target, output_format=parsed_args.format)

    if parsed_args.command == "analyze":
        return run_analyze_command(parsed_args)

    if parsed_args.command == "ci":
        return run_ci_command(parsed_args)

    if parsed_args.command == "secrets":
        return run_workspace_secrets_command(parsed_args.target, parsed_args.format)

    if parsed_args.command == "git":
        return run_git_command(parsed_args)

    if parsed_args.command == "taint":
        return run_taint_command(parsed_args)

    if parsed_args.command == "callgraph":
        return run_callgraph_command(parsed_args)

    if parsed_args.command == "languages":
        handle_languages_command(parsed_args)
        return 0

    if parsed_args.command == "attack-paths":
        return handle_attack_paths_command(parsed_args)

    if parsed_args.command == "verify":
        return handle_verify_command(parsed_args)

    if parsed_args.command == "gate":
        from python_hunter.interfaces.cli.commands.gate import run_gate_command

        return run_gate_command(parsed_args)

    if parsed_args.command == "baseline":
        from python_hunter.interfaces.cli.commands.baseline import run_baseline_command

        return run_baseline_command(parsed_args)

    if parsed_args.command == "diff":
        from python_hunter.interfaces.cli.commands.baseline import run_diff_command

        return run_diff_command(parsed_args)

    if parsed_args.command == "explain":
        from python_hunter.interfaces.cli.commands.explain import run_explain_command

        return run_explain_command(parsed_args)

    if parsed_args.command == "rules":
        if parsed_args.rules_action == "list" or not parsed_args.rules_action:
            return run_rules_list_command()
        elif parsed_args.rules_action == "info":
            return run_rules_info_command(parsed_args.rule_id)

    if parsed_args.command in HANDLERS:
        return HANDLERS[parsed_args.command](parsed_args)

    if not parsed_args.command:
        parser.print_help()
        return 0

    return 0


def cli() -> NoReturn:
    """Entry point wrapper for script invocation."""
    sys.exit(run_cli())


if __name__ == "__main__":
    cli()
