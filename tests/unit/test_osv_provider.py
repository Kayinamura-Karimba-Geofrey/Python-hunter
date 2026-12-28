"""Unit Tests for OSV Vulnerability Provider & Cache."""

import json
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

from python_hunter.domain.common.enums import Severity
from python_hunter.domain.vulnerabilities.models import (
    AffectedRange,
    PackageIdentity,
    Vulnerability,
)
from python_hunter.domain.vulnerabilities.providers.base import (
    ProviderStatus,
    VulnerabilityLookupError,
)
from python_hunter.infrastructure.vulnerabilities.providers.cache import CachedVulnerabilityProvider
from python_hunter.infrastructure.vulnerabilities.providers.fake import FakeVulnerabilityProvider
from python_hunter.infrastructure.vulnerabilities.providers.osv import OSVProvider


class TestOSVProviderAndCache(unittest.TestCase):
    """Test suite for OSV response parsing and caching functionality."""

    def test_osv_record_parsing(self) -> None:
        provider = OSVProvider()
        raw_osv = {
            "id": "GHSA-c5vv-522r-2679",
            "summary": "Urllib3 header injection",
            "details": "Urllib3 vulnerability details",
            "aliases": ["CVE-2021-33503"],
            "published": "2021-06-04T19:28:44Z",
            "affected": [
                {
                    "package": {"name": "urllib3", "ecosystem": "PyPI"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.26.5"}],
                        }
                    ],
                }
            ],
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
            ],
        }

        vuln = provider._parse_osv_record(raw_osv, "urllib3")
        self.assertEqual(vuln.id, "GHSA-c5vv-522r-2679")
        self.assertEqual(vuln.aliases, ["CVE-2021-33503"])
        self.assertEqual(vuln.fixed_versions, ["1.26.5"])
        self.assertEqual(vuln.severity, Severity.HIGH)

    def test_fake_provider_query(self) -> None:
        fake = FakeVulnerabilityProvider()
        fake.add_vulnerability(
            "requests",
            Vulnerability(
                id="CVE-2023-0001",
                summary="Fake Vulnerability",
                affected_package="requests",
                affected_ranges=[
                    AffectedRange(
                        range_type="ECOSYSTEM",
                        events=[{"introduced": "2.0.0"}, {"fixed": "2.20.0"}],
                    )
                ],
                fixed_versions=["2.20.0"],
            ),
        )

        pkg = PackageIdentity(ecosystem="PyPI", name="requests")
        vulns = fake.query(pkg, "2.19.0")
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0].id, "CVE-2023-0001")

    def test_cached_provider_offline_mode(self) -> None:
        with tempfile.TemporaryDirectory() as cache_dir:
            cached = CachedVulnerabilityProvider(
                FakeVulnerabilityProvider(), cache_dir=cache_dir, offline=True
            )

            vulns = cached.query(REQUESTS, "2.19.0")
            self.assertEqual(vulns, [])
            self.assertEqual(cached.status.value, "OFFLINE")
            self.assertEqual(cached.uncached, ["requests"])

    def test_osv_network_failure_raises_instead_of_reporting_no_vulnerabilities(self) -> None:
        provider = OSVProvider()
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with self.assertRaises(VulnerabilityLookupError):
                provider.query(REQUESTS, "2.19.0")
        self.assertEqual(provider.status.value, "UNAVAILABLE")

    def test_osv_batch_fetches_full_records_only_for_packages_with_hits(self) -> None:
        provider = OSVProvider()
        flask = PackageIdentity(ecosystem="PyPI", name="flask")
        batch = _response(
            {"results": [{"vulns": [{"id": "GHSA-x", "modified": "2024-01-01T00:00:00Z"}]}, {}]}
        )
        detail = _response({"vulns": [OSV_RECORD]})
        with mock.patch("urllib.request.urlopen", side_effect=[batch, detail]) as urlopen:
            results = provider.batch_query([(REQUESTS, "2.19.0"), (flask, "3.0.0")])

        self.assertEqual(urlopen.call_count, 2)  # one batch call, one detail call for requests
        self.assertEqual(results["requests"][0].fixed_versions, ["2.20.0"])
        self.assertEqual(results["flask"], [])

    def test_cache_does_not_store_failed_lookups(self) -> None:
        fake = FakeVulnerabilityProvider()
        fake.set_status(ProviderStatus.UNAVAILABLE)
        with tempfile.TemporaryDirectory() as cache_dir:
            cached = CachedVulnerabilityProvider(fake, cache_dir=cache_dir)
            with self.assertRaises(VulnerabilityLookupError):
                cached.batch_query([(REQUESTS, "2.19.0")])

            # Once the source is back, the real answer comes through.
            fake.set_status(ProviderStatus.AVAILABLE)
            fake.add_vulnerability("requests", _vuln("CVE-1"))
            self.assertEqual([v.id for v in cached.query(REQUESTS, "2.19.0")], ["CVE-1"])

    def test_cache_refetches_expired_entries_online_and_uses_them_offline(self) -> None:
        fake = FakeVulnerabilityProvider()
        with tempfile.TemporaryDirectory() as cache_dir:
            CachedVulnerabilityProvider(fake, cache_dir=cache_dir).query(
                REQUESTS, "2.19.0"
            )  # caches []

            fake.add_vulnerability("requests", _vuln("CVE-NEW"))
            # Fresh entry: served from cache.
            self.assertEqual(
                CachedVulnerabilityProvider(fake, cache_dir=cache_dir).query(REQUESTS, "2.19.0"), []
            )
            # Expired entry: refetched online.
            expired = CachedVulnerabilityProvider(fake, cache_dir=cache_dir, ttl_hours=0)
            self.assertEqual([v.id for v in expired.query(REQUESTS, "2.19.0")], ["CVE-NEW"])

    def test_cache_reads_old_format_as_stale(self) -> None:
        with tempfile.TemporaryDirectory() as cache_dir:
            old = {"PyPI:requests:2.19.0": [{"id": "CVE-OLD", "summary": "", "severity": "HIGH"}]}
            with open(
                os.path.join(cache_dir, "vulnerabilities_cache.json"), "w", encoding="utf-8"
            ) as f:
                json.dump(old, f)

            offline = CachedVulnerabilityProvider(
                FakeVulnerabilityProvider(), cache_dir=cache_dir, offline=True
            )
            self.assertEqual([v.id for v in offline.query(REQUESTS, "2.19.0")], ["CVE-OLD"])
            online = CachedVulnerabilityProvider(FakeVulnerabilityProvider(), cache_dir=cache_dir)
            self.assertEqual(online.query(REQUESTS, "2.19.0"), [])


REQUESTS = PackageIdentity(ecosystem="PyPI", name="requests")

OSV_RECORD = {
    "id": "GHSA-x",
    "summary": "test",
    "affected": [
        {
            "package": {"name": "requests", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}],
        }
    ],
}


def _vuln(vuln_id: str) -> Vulnerability:
    return Vulnerability(id=vuln_id, summary="", affected_package="requests")


def _response(body: dict[str, object]) -> mock.MagicMock:
    resp = mock.MagicMock()
    resp.__enter__.return_value.read.return_value = json.dumps(body).encode("utf-8")
    return resp


if __name__ == "__main__":
    unittest.main()
