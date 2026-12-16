"""Abstract Base Framework Adapter Interface."""

from abc import ABC, abstractmethod
from typing import Any

from python_hunter.domain.ast.models import ASTDocument
from python_hunter.domain.callgraph.models import EntryPoint, EntryPointType
from python_hunter.domain.findings.finding import Finding
from python_hunter.domain.frameworks.models import (
    FrameworkEvidence,
    FrameworkProfile,
    FrameworkRoute,
    FrameworkType,
)
from python_hunter.domain.taint.models import TaintSinkCategory, TaintSourceCategory


class BaseFrameworkAdapter(ABC):
    """Abstract base class for framework-specific analysis adapters."""

    @property
    @abstractmethod
    def framework_type(self) -> FrameworkType:
        """Framework type identifier."""

    @abstractmethod
    def detect(self, documents: list[ASTDocument], dependencies: list[Any] | None = None) -> list[FrameworkEvidence]:
        """Detect evidence of framework presence in project AST documents."""

    def discover_entry_points(self, documents: list[ASTDocument]) -> list[EntryPoint]:
        """Discover framework routes or task entry points."""
        return [
            EntryPoint(
                name=route.handler_name,
                qualified_name=route.handler_qualified_name,
                entry_type=EntryPointType.HTTP_ROUTE,
                file_path=route.file_path,
                location=route.location,
                route_path=route.path,
                http_method=route.http_method,
            )
            for route in self.discover_routes(documents)
        ]

    def discover_routes(self, documents: list[ASTDocument]) -> list[FrameworkRoute]:
        """Discover framework HTTP routes and handlers."""
        return []

    @abstractmethod
    def discover_sources(self, documents: list[ASTDocument]) -> dict[str, TaintSourceCategory]:
        """Register framework-specific input sources into taint configuration."""

    @abstractmethod
    def discover_sinks(self, documents: list[ASTDocument]) -> dict[str, TaintSinkCategory]:
        """Register framework-specific security sinks into taint configuration."""

    @abstractmethod
    def analyze_framework_patterns(self, documents: list[ASTDocument], profile: FrameworkProfile) -> list[Finding]:
        """Execute framework-specific security pattern analysis (e.g. debug mode, secret keys)."""
