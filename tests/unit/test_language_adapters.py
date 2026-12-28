"""Contract tests that every registered language adapter must satisfy."""

from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from python_hunter.domain.language.adapter import LanguageAdapter
from python_hunter.domain.language.engine import PolyglotSecurityAnalysisEngine
from python_hunter.domain.language.models import Language
from python_hunter.domain.language.python_adapter import PythonLanguageAdapter
from python_hunter.domain.language.registry import LanguageRegistry

ADAPTERS = list(LanguageRegistry()._adapters.values())


@pytest.mark.parametrize("adapter", ADAPTERS, ids=lambda a: a.language.value)
def test_build_ir_returns_ir_for_the_language(adapter: LanguageAdapter, tmp_path: Path) -> None:
    ir = adapter.build_ir(str(tmp_path))
    # The TypeScript adapter shares the JavaScript converter.
    expected = {Language.TYPESCRIPT: {Language.TYPESCRIPT, Language.JAVASCRIPT}}
    assert ir.language in expected.get(adapter.language, {adapter.language})


@pytest.mark.parametrize("adapter", ADAPTERS, ids=lambda a: a.language.value)
def test_unreadable_file_is_logged(
    adapter: Any, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    missing = str(tmp_path / "missing")
    assert adapter._analyze_file(missing) == []
    assert f"Analysis of {missing} is incomplete" in caplog.text


def test_failed_analyzer_is_logged(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    (tmp_path / "app.py").write_text("x = 1\n")
    with patch.object(PythonLanguageAdapter, "analyze", side_effect=RuntimeError("boom")):
        result = PolyglotSecurityAnalysisEngine().analyze_workspace(str(tmp_path))
    assert result["analyzers_run"] == []
    assert "python analyzer failed, its findings are missing: boom" in caplog.text
