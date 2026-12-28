"""A manifest that cannot be read must never look like a project with no dependencies."""

from pathlib import Path

import pytest

from python_hunter.application.use_cases.analyze_dependencies import AnalyzeDependenciesUseCase
from python_hunter.domain.dependencies.models import DependencyInventory
from python_hunter.interfaces.cli.main import run_cli

MALFORMED = {
    "poetry.lock": "[[package]\nname = ",
    "uv.lock": "[[package]\nname = ",
    "pyproject.toml": '[project\nname = "x"',
    "Pipfile": "[packages\n",
    "Pipfile.lock": '{"default": {"requests": ',
    "setup.cfg": "install_requires = requests\n",
    "setup.py": "setup(install_requires=[",
}


@pytest.mark.parametrize("name", MALFORMED)
def test_malformed_manifest_marks_the_check_incomplete(name: str, tmp_path: Path) -> None:
    (tmp_path / name).write_text(MALFORMED[name])
    (tmp_path / "requirements.txt").write_text("flask\n")

    result = AnalyzeDependenciesUseCase().execute(str(tmp_path))

    assert result["unparsed_manifests"] == [name]
    assert result["files_failed"] == 1
    inventory = result["inventory"]
    assert isinstance(inventory, DependencyInventory)
    # The other manifests are still analyzed.
    assert [d.name for d in inventory.dependencies] == ["flask"]


@pytest.mark.parametrize(
    ("command", "code"),
    [
        (["scan", "--no-record"], 5),
        (["gate"], 2),
        (["vulnerabilities"], 2),
        (["dependencies"], 2),
        (["report", "--format", "json"], 5),
        (["sbom"], 1),
        (["fix", "--dry-run"], 1),
    ],
    ids=lambda value: value[0] if isinstance(value, list) else None,
)
def test_commands_fail_on_a_malformed_lockfile(
    command: list[str], code: int, tmp_path: Path
) -> None:
    assert run_cli([command[0], str(tmp_path), *command[1:]]) == 0
    (tmp_path / "poetry.lock").write_text(MALFORMED["poetry.lock"])
    assert run_cli([command[0], str(tmp_path), *command[1:]]) == code


def test_setup_cfg_dependencies_are_found(tmp_path: Path) -> None:
    (tmp_path / "setup.cfg").write_text("[options]\ninstall_requires =\n    requests==2.19.0\n")

    result = AnalyzeDependenciesUseCase().execute(str(tmp_path))

    inventory = result["inventory"]
    assert isinstance(inventory, DependencyInventory)
    assert [(d.name, d.version) for d in inventory.dependencies] == [("requests", "2.19.0")]
    assert result["files_failed"] == 0
