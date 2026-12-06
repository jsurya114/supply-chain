# models.py: the data shapes (user, scan, package, finding) used across the app.
# Each shape is added in the step that first needs it.
# Step 1 adds Package and DependencyResult.
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Package:
    """One installed npm package at one exact version.

    Example: Package(name="lodash", version="4.17.15", is_direct=True)
    """

    name: str
    version: str
    is_direct: bool  # True if the project asked for it; False if it came in via another package

    @property
    def key(self) -> str:
        """Unique id used in the dependency tree. Example: "lodash@4.17.15"."""
        return f"{self.name}@{self.version}"


@dataclass
class DependencyResult:
    """Everything the parser learned about a project's dependencies.

    packages: flat list of every package, direct and transitive.
    tree: parent -> children, keyed by "name@version". The special key
          ROOT_NODE_NAME (see config.py) holds the project's direct dependencies.

    Example tree: {"(project)": ["express@4.17.1"], "express@4.17.1": ["debug@2.6.9"], ...}
    """

    project_name: str
    packages: list[Package] = field(default_factory=list)
    tree: dict[str, list[str]] = field(default_factory=dict)
