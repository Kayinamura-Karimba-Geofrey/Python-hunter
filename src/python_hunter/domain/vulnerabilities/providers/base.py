"""Vulnerability Provider Abstract Base Interface."""

from abc import ABC, abstractmethod
from enum import Enum

from python_hunter.domain.vulnerabilities.models import PackageIdentity, Vulnerability


class ProviderStatus(str, Enum):  # - StrEnum would change str() output
    """Execution and availability status of a vulnerability intelligence provider."""

    AVAILABLE = "AVAILABLE"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"
    OFFLINE = "OFFLINE"
    RATE_LIMITED = "RATE_LIMITED"
    ERROR = "ERROR"


class VulnerabilityLookupError(RuntimeError):
    """A provider could not answer a query.

    Raised instead of returning an empty list, because an empty list means "no known
    vulnerabilities" and would let a failed lookup pass as a clean result.
    """


class VulnerabilityProvider(ABC):
    """Abstract interface for vulnerability intelligence databases and APIs."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider identifier name (e.g., 'OSV', 'NVD', 'GHSA')."""
        ...

    @property
    @abstractmethod
    def status(self) -> ProviderStatus:
        """Current operational status of the provider."""
        ...

    @abstractmethod
    def query(self, package: PackageIdentity, version: str | None = None) -> list[Vulnerability]:
        """Query vulnerability records for a specific package identity and optional version.

        Returns an empty list only when the source has no records for the package. Raises
        VulnerabilityLookupError when the source could not be queried.
        """
        ...

    def batch_query(
        self, queries: list[tuple[PackageIdentity, str | None]]
    ) -> dict[str, list[Vulnerability]]:
        """Batch query vulnerability records for multiple packages.

        Returns mapping from package.normalized_name -> list of Vulnerability entities.
        Default implementation delegates sequentially to `query()`.
        """
        results: dict[str, list[Vulnerability]] = {}
        for package, version in queries:
            vulnerabilities = self.query(package, version)
            results[package.normalized_name] = vulnerabilities
        return results
