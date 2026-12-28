"""Cached and Offline Vulnerability Intelligence Provider Wrapper."""

import contextlib
import json
import logging
import os
import tempfile
from datetime import UTC, datetime, timedelta
from typing import Any

from python_hunter.domain.vulnerabilities.models import (
    CVSS,
    AffectedRange,
    PackageIdentity,
    Vulnerability,
)
from python_hunter.domain.vulnerabilities.providers.base import (
    ProviderStatus,
    VulnerabilityProvider,
)
from python_hunter.infrastructure.storage.scan_store import default_data_dir

logger = logging.getLogger(__name__)


def default_cache_dir() -> str:
    """Vulnerability cache directory: PYH_DATA_DIR/cache, so it does not depend on the cwd."""
    return str(default_data_dir() / "cache")


class CachedVulnerabilityProvider(VulnerabilityProvider):
    """Decorator provider that adds disk and memory caching and an offline mode.

    Entries older than the TTL are refetched when online. Offline, every cached entry is
    used whatever its age, and a package with no entry is recorded in `uncached` so callers
    can report that it was not checked. Failed lookups are never cached.
    """

    def __init__(
        self,
        inner_provider: VulnerabilityProvider,
        cache_dir: str | None = None,
        ttl_hours: int = 24,
        offline: bool = False,
    ) -> None:
        self.inner_provider = inner_provider
        self.cache_dir = cache_dir or default_cache_dir()
        self.ttl = timedelta(hours=ttl_hours)
        self.offline = offline
        self.uncached: list[str] = []
        self._memory_cache: dict[str, tuple[datetime | None, list[Vulnerability]]] = {}
        self._cache_file = os.path.join(self.cache_dir, "vulnerabilities_cache.json")
        self._load_cache()

    @property
    def name(self) -> str:
        suffix = " (Offline)" if self.offline else " (Cached)"
        return f"{self.inner_provider.name}{suffix}"

    @property
    def status(self) -> ProviderStatus:
        if self.offline:
            return ProviderStatus.OFFLINE
        return self.inner_provider.status

    @staticmethod
    def _key(package: PackageIdentity, version: str | None) -> str:
        return f"{package.ecosystem}:{package.normalized_name}:{version or 'ANY'}"

    def _lookup(self, key: str) -> list[Vulnerability] | None:
        entry = self._memory_cache.get(key)
        if entry is None:
            return None
        fetched_at, vulns = entry
        if self.offline:
            return vulns
        if fetched_at is None or datetime.now(UTC) - fetched_at > self.ttl:
            return None
        return vulns

    def _store(self, key: str, vulns: list[Vulnerability]) -> None:
        self._memory_cache[key] = (datetime.now(UTC), vulns)

    def query(self, package: PackageIdentity, version: str | None = None) -> list[Vulnerability]:
        key = self._key(package, version)
        cached = self._lookup(key)
        if cached is not None:
            return cached
        if self.offline:
            self.uncached.append(package.normalized_name)
            return []

        vulns = self.inner_provider.query(package, version)  # raises on failure: nothing cached
        self._store(key, vulns)
        self._save_cache()
        return vulns

    def batch_query(
        self, queries: list[tuple[PackageIdentity, str | None]]
    ) -> dict[str, list[Vulnerability]]:
        results: dict[str, list[Vulnerability]] = {}
        misses: list[tuple[PackageIdentity, str | None]] = []
        for package, version in queries:
            cached = self._lookup(self._key(package, version))
            if cached is not None:
                results[package.normalized_name] = cached
            elif self.offline:
                self.uncached.append(package.normalized_name)
                results[package.normalized_name] = []
            else:
                misses.append((package, version))

        if misses:
            fetched = self.inner_provider.batch_query(misses)  # raises on failure: nothing cached
            for package, version in misses:
                vulns = fetched.get(package.normalized_name, [])
                self._store(self._key(package, version), vulns)
                results[package.normalized_name] = vulns
            self._save_cache()
        return results

    def _load_cache(self) -> None:
        if not os.path.exists(self._cache_file):
            return
        try:
            with open(self._cache_file, encoding="utf-8") as f:
                data = json.load(f)
            for key, val in data.items():
                if isinstance(val, list):
                    # Old format without a timestamp: usable offline, refetched online.
                    self._memory_cache[key] = (None, [self._dict_to_vuln(v) for v in val])
                else:
                    fetched_at = datetime.fromisoformat(val["fetched_at"])
                    self._memory_cache[key] = (
                        fetched_at,
                        [self._dict_to_vuln(v) for v in val["vulns"]],
                    )
        except (OSError, ValueError, KeyError, TypeError) as e:
            logger.warning("Failed to load vulnerability cache file: %s", e)

    def _save_cache(self) -> None:
        try:
            os.makedirs(self.cache_dir, mode=0o700, exist_ok=True)
            serializable: dict[str, Any] = {
                key: {
                    "fetched_at": fetched_at.isoformat()
                    if fetched_at
                    else datetime.min.replace(tzinfo=UTC).isoformat(),
                    "vulns": [self._vuln_to_dict(v) for v in vulns],
                }
                for key, (fetched_at, vulns) in self._memory_cache.items()
            }
            # Atomic, no-symlink write: never follow a pre-planted symlink at the cache path.
            if os.path.islink(self._cache_file):
                logger.warning(
                    "Refusing to write vulnerability cache through symlink: %s", self._cache_file
                )
                return
            fd, tmp_path = tempfile.mkstemp(prefix=".pyh_vulncache_", dir=self.cache_dir)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(serializable, f, indent=2)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, self._cache_file)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
                raise
        except OSError as e:
            logger.warning("Failed to write vulnerability cache file: %s", e)

    def _vuln_to_dict(self, v: Vulnerability) -> dict[str, Any]:
        return {
            "id": v.id,
            "summary": v.summary,
            "description": v.description,
            "aliases": v.aliases,
            "affected_ecosystem": v.affected_ecosystem,
            "affected_package": v.affected_package,
            "affected_ranges": [
                {
                    "range_type": r.range_type,
                    "events": r.events,
                    "database_specific": r.database_specific,
                }
                for r in v.affected_ranges
            ],
            "fixed_versions": v.fixed_versions,
            "severity": v.severity.value,
            "cvss": {
                "version": v.cvss.version,
                "base_score": v.cvss.base_score,
                "vector_string": v.cvss.vector_string,
            }
            if v.cvss
            else None,
            "references": v.references,
            "published_at": v.published_at.isoformat() if v.published_at else None,
            "modified_at": v.modified_at.isoformat() if v.modified_at else None,
            "withdrawn_at": v.withdrawn_at.isoformat() if v.withdrawn_at else None,
            "source": v.source,
            "metadata": v.metadata,
        }

    def _dict_to_vuln(self, d: dict[str, Any]) -> Vulnerability:
        from python_hunter.domain.common.enums import Severity

        cvss_d = d.get("cvss")
        cvss_obj = (
            CVSS(
                version=cvss_d["version"],
                base_score=cvss_d["base_score"],
                vector_string=cvss_d.get("vector_string", ""),
            )
            if cvss_d
            else None
        )

        return Vulnerability(
            id=d["id"],
            summary=d.get("summary", ""),
            description=d.get("description", ""),
            aliases=d.get("aliases", []),
            affected_ecosystem=d.get("affected_ecosystem", "PyPI"),
            affected_package=d.get("affected_package", ""),
            affected_ranges=[
                AffectedRange(
                    range_type=r.get("range_type", "ECOSYSTEM"),
                    events=r.get("events", []),
                    database_specific=r.get("database_specific", {}),
                )
                for r in d.get("affected_ranges", [])
            ],
            fixed_versions=d.get("fixed_versions", []),
            severity=Severity(d.get("severity", "MEDIUM")),
            cvss=cvss_obj,
            references=d.get("references", []),
            published_at=datetime.fromisoformat(d["published_at"])
            if d.get("published_at")
            else None,
            modified_at=datetime.fromisoformat(d["modified_at"]) if d.get("modified_at") else None,
            withdrawn_at=datetime.fromisoformat(d["withdrawn_at"])
            if d.get("withdrawn_at")
            else None,
            source=d.get("source", "Cache"),
            metadata=d.get("metadata", {}),
        )
