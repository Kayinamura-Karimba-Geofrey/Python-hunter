# Changelog

## 0.1.0 (unreleased)

First release, published on PyPI as `python-hunter-security`. Python Hunter is alpha software; see the project status table in the [README](README.md#project-status).

### Included

- `scan`, `gate` and `ci`: static analysis, secrets, malware and dependency checks, with SARIF, JSON, HTML, Markdown and CSV output.
- `dependencies`, `vulnerabilities`, `sbom` and `fix`: Python dependency analysis, OSV vulnerability lookup, CycloneDX and SPDX output, and upgrades to published fixed versions.
- `clean`, `diagnostics`, `lsp`, `tui` and `report`.
- A REST API and dashboard for a single user.

### Behavior to know about

- Vulnerability lookups send package names and versions to `api.osv.dev`. Set `PYH_OFFLINE=1` to use only cached records.
- A check that cannot finish never counts as clean. Failed lookups, unreadable files and manifests that cannot be parsed mark the scan as incomplete and fail the gate.
- Incomplete reports get no compliance grade.
- Commands whose output is still simulated are disabled unless `PYH_EXPERIMENTAL=1` is set.
