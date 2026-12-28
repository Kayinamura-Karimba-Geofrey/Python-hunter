"""Dependency Domain Entities, Value Objects, and Universal SCA Representations."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from python_hunter.domain.dependencies.normalization import normalize_package_name


class Ecosystem(str, Enum):
    """Supported dependency ecosystems."""

    PYTHON = "pypi"
    JAVASCRIPT = "npm"
    MAVEN = "maven"
    GRADLE = "gradle"
    GO_MODULES = "go"
    CRATES_IO = "crates"
    COMPOSER = "composer"
    RUBYGEMS = "rubygems"
    GENERIC = "generic"


class DependencyType(str, Enum):
    """Taxonomy of dependency lifecycle and usage types."""

    DIRECT = "DIRECT"
    TRANSITIVE = "TRANSITIVE"
    DEVELOPMENT = "DEVELOPMENT"
    OPTIONAL = "OPTIONAL"
    TEST = "TEST"
    BUILD = "BUILD"
    RUNTIME = "RUNTIME"
    UNKNOWN = "UNKNOWN"


class PackageManager(str, Enum):
    """Supported packaging tools."""

    PIP = "pip"
    POETRY = "poetry"
    PIPENV = "pipenv"
    UV = "uv"
    SETUPTOOLS = "setuptools"
    NPM = "npm"
    YARN = "yarn"
    PNPM = "pnpm"
    MAVEN = "maven"
    GRADLE = "gradle"
    GO = "go"
    CARGO = "cargo"
    COMPOSER = "composer"
    BUNDLER = "bundler"
    UNKNOWN = "unknown"


class ManifestType(str, Enum):
    """Supported dependency manifest and lockfile types."""

    REQUIREMENTS_TXT = "requirements.txt"
    PYPROJECT_TOML = "pyproject.toml"
    PIPFILE = "Pipfile"
    PIPFILE_LOCK = "Pipfile.lock"
    POETRY_LOCK = "poetry.lock"
    UV_LOCK = "uv.lock"
    SETUP_PY = "setup.py"
    SETUP_CFG = "setup.cfg"
    PACKAGE_JSON = "package.json"
    PACKAGE_LOCK_JSON = "package-lock.json"
    YARN_LOCK = "yarn.lock"
    PNPM_LOCK = "pnpm-lock.yaml"
    POM_XML = "pom.xml"
    BUILD_GRADLE = "build.gradle"
    GRADLE_LOCKFILE = "gradle.lockfile"
    GO_MOD = "go.mod"
    GO_SUM = "go.sum"
    CARGO_TOML = "Cargo.toml"
    CARGO_LOCK = "Cargo.lock"
    COMPOSER_JSON = "composer.json"
    COMPOSER_LOCK = "composer.lock"
    GEMFILE = "Gemfile"
    GEMFILE_LOCK = "Gemfile.lock"


class SourceType(str, Enum):
    """Source origin of a dependency package."""

    REGISTRY = "registry"
    PYPI = "pypi"
    NPM = "npm"
    VCS = "vcs"
    GIT = "git"
    URL = "url"
    LOCAL = "local"
    WORKSPACE = "workspace"
    UNKNOWN = "unknown"


@dataclass
class DependencySource:
    """Detailed source origin and integrity hashes of a package."""

    source_type: SourceType = SourceType.REGISTRY
    url: str = ""
    vcs_repo: str = ""
    vcs_ref: str = ""
    hashes: list[str] = field(default_factory=list)


@dataclass
class Dependency:
    """Universal domain entity representing a single third-party or internal dependency."""

    name: str
    normalized_name: str = ""
    ecosystem: Ecosystem = Ecosystem.PYTHON
    version: str = ""
    version_constraint: str = ""
    package_manager: PackageManager = PackageManager.UNKNOWN
    dependency_types: set[DependencyType] = field(default_factory=lambda: {DependencyType.RUNTIME})
    source: DependencySource = field(default_factory=DependencySource)
    manifest_path: str = ""
    is_direct: bool = True
    is_transitive: bool = False
    is_optional: bool = False
    is_development: bool = False
    is_internal: bool = False
    integrity_hash: str = ""
    license: str = "UNKNOWN"
    dependency_path: list[str] = field(default_factory=list)  # app -> pkg A -> pkg B
    platform_marker: str = ""
    extra: str = ""
    yanked: bool = False
    yanked_reason: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.normalized_name:
            self.normalized_name = normalize_package_name(self.name)


@dataclass
class DependencyGraphNode:
    """Node representation in dependency graph."""

    dependency: Dependency
    dependencies: list[str] = field(default_factory=list)  # List of normalized child names


@dataclass
class DependencyGraph:
    """Directed Acyclic Graph (DAG) representing project dependency trees across ecosystems."""

    nodes: dict[str, DependencyGraphNode] = field(default_factory=dict)
    root_dependencies: list[str] = field(default_factory=list)

    def add_dependency(self, dep: Dependency, child_names: list[str] | None = None) -> None:
        """Add a dependency node and its outgoing edge connections."""
        norm_name = dep.normalized_name
        child_norms = [normalize_package_name(c) for c in (child_names or [])]
        self.nodes[norm_name] = DependencyGraphNode(dependency=dep, dependencies=child_norms)
        if dep.is_direct and norm_name not in self.root_dependencies:
            self.root_dependencies.append(norm_name)

    def get_node(self, name: str) -> DependencyGraphNode | None:
        """Retrieve node by name or normalized name."""
        norm = normalize_package_name(name)
        return self.nodes.get(norm)

    def get_paths_to(self, target_name: str) -> list[list[str]]:
        """Find all dependency paths from root dependencies to target_name."""
        norm_target = normalize_package_name(target_name)
        paths: list[list[str]] = []

        def _dfs(current: str, current_path: list[str], visited: set[str]) -> None:
            if current == norm_target:
                paths.append(list(current_path))
                return

            node = self.nodes.get(current)
            if not node:
                return

            for child in node.dependencies:
                if child not in visited:
                    visited.add(child)
                    current_path.append(child)
                    _dfs(child, current_path, visited)
                    current_path.pop()
                    visited.remove(child)

        for root in self.root_dependencies:
            if root == norm_target:
                paths.append([root])
            else:
                _dfs(root, [root], {root})

        return paths or [[norm_target]]

    def to_tree_str(self) -> str:
        """Render readable ascii dependency tree."""
        lines: list[str] = []
        visited: set[str] = set()

        def _render_node(norm_name: str, prefix: str = "", is_last: bool = True) -> None:
            node = self.nodes.get(norm_name)
            if not node:
                return

            dep = node.dependency
            ver = dep.version or dep.version_constraint or "unpinned"
            connector = "└── " if is_last else "├── "
            lines.append(f"{prefix}{connector}{dep.name}=={ver} [{dep.ecosystem.value}]")

            if norm_name in visited:
                return
            visited.add(norm_name)

            children = node.dependencies
            child_prefix = prefix + ("    " if is_last else "│   ")
            for idx, child in enumerate(children):
                _render_node(child, child_prefix, idx == len(children) - 1)

        for idx, root in enumerate(self.root_dependencies):
            _render_node(root, "", idx == len(self.root_dependencies) - 1)

        return "\n".join(lines)


@dataclass
class DependencyInventory:
    """Structured inventory summary of scanned dependencies."""

    package_manager: PackageManager = PackageManager.UNKNOWN
    manifests: list[str] = field(default_factory=list)
    total_count: int = 0
    direct_count: int = 0
    transitive_count: int = 0
    development_count: int = 0
    optional_count: int = 0
    vcs_count: int = 0
    url_count: int = 0
    local_count: int = 0
    dependencies: list[Dependency] = field(default_factory=list)
    graph: DependencyGraph = field(default_factory=DependencyGraph)
