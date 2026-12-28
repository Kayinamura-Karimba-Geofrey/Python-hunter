"""Language Package Initialization with lazy adapter loading."""

from typing import Any

from python_hunter.domain.language.models import AnalyzerCapability, Language, LanguageCapabilities

__all__ = [
    "AnalyzerCapability",
    "Language",
    "LanguageAdapter",
    "LanguageCapabilities",
    "LanguageRegistry",
    "PolyglotSecurityAnalysisEngine",
    "PythonLanguageAdapter",
]


def __getattr__(name: str) -> Any:
    if name == "LanguageAdapter":
        from python_hunter.domain.language.adapter import LanguageAdapter

        return LanguageAdapter
    if name == "PythonLanguageAdapter":
        from python_hunter.domain.language.python_adapter import PythonLanguageAdapter

        return PythonLanguageAdapter
    if name == "LanguageRegistry":
        from python_hunter.domain.language.registry import LanguageRegistry

        return LanguageRegistry
    if name == "PolyglotSecurityAnalysisEngine":
        from python_hunter.domain.language.engine import PolyglotSecurityAnalysisEngine

        return PolyglotSecurityAnalysisEngine
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")
