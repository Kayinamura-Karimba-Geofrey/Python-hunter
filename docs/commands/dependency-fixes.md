# Automated Dependency Fixes (`fix`)

The `fix` command upgrades dependencies with published security fixes and pins loose constraints to the version your lockfile already resolved. It edits manifests in place, or commits the change to a branch and opens a GitHub pull request.

It never invents a version. Every new version comes from one of two places:

* **A published fix.** For each package the vulnerability scan marks as affected, `fix` uses the lowest fixed version above the installed one that the advisory source (OSV) lists. When several advisories affect one package, it takes the highest of those fixes so a single upgrade clears all of them. An advisory with no published fix is reported, not upgraded.
* **A resolved version.** A broad constraint (`requests>=2.0`, `^1.2`, `*`, or a bare name) is pinned to the exact version recorded in a lockfile. Without a lockfile there is no safe pin, so the entry is left as it is.

---

## 1. Supported Manifests

| Ecosystem | Manifest File | What changes |
| :--- | :--- | :--- |
| **Python (pip)** | `requirements.txt` | The version specifier becomes `==<version>`. Extras (`requests[socks]`), environment markers (`; python_version >= "3.8"`) and trailing comments are kept. |
| **Python (PEP 621 / Poetry)** | `pyproject.toml` | Dependency strings in `[project]` keep their extras and markers; `[tool.poetry.dependencies]` entries are matched by exact name, so fixing `requests` never touches `grequests`. |
| **Node.js (npm / yarn)** | `package.json` | Entries in `dependencies`, `devDependencies` and `peerDependencies`. |

`.git`, `node_modules`, `__pycache__`, `.venv` and `venv` directories are skipped.

---

## 2. Command: `python-hunter fix`

### Syntax
```bash
python-hunter fix [TARGET] [OPTIONS]
```

### Options Reference

| Option | Choices | Default | Description |
| :--- | :--- | :--- | :--- |
| `target` | Positional | `.` | Project directory. A path that does not exist is an error. |
| `--dry-run` | Flag | `False` | Show the proposed changes without writing files. |
| `--unpinned-only` | Flag | `False` | Only pin broad constraints to their resolved version. |
| `--vulns-only` | Flag | `False` | Only apply published fixes for affected packages. |
| `--create-pr` | Flag | `False` | Commit the changes to a new branch, push it, and open a GitHub pull request. |
| `--branch` | String | `main` | Base branch for the pull request. |
| `--offline` | Flag | `False` | Use only cached OSV records. Packages missing from the cache are listed as warnings. Same as `PYH_OFFLINE=1`. |
| `--format` | `terminal`, `json` | `terminal` | Output format. The JSON result includes `errors` and `warnings` lists. |

### Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Finished; any applicable fixes were applied (or shown, with `--dry-run`). |
| `1` | The target does not exist, the vulnerability lookup failed (lockfile pinning still runs), a manifest could not be read or written, or the commit or push for `--create-pr` failed. |

---

## 3. Usage Examples

### Preview
```bash
python-hunter fix . --dry-run
```

### Apply in place
```bash
python-hunter fix .
```

For a project whose lockfile resolves `jinja2` to `3.1.2`, with an advisory fixed in `3.1.3`:

```diff
- jinja2>=3.0
+ jinja2==3.1.3
```

### Only security fixes
```bash
python-hunter fix . --vulns-only
```

### Open a pull request
Run it inside a clone whose `origin` points at GitHub:

```bash
export GITHUB_TOKEN=...   # or GH_TOKEN; needs permission to open pull requests
python-hunter fix . --create-pr --branch main
```

1. Creates the branch `fix/dependencies-<timestamp>`.
2. Commits only the changed manifests, as "Python Hunter Security". The identity is passed to that one commit; your repository's git config is not changed.
3. Pushes the branch to `origin`.
4. Opens the pull request through the GitHub API. Without a token, or if the API call fails, it prints a compare URL so you can open the pull request by hand.
