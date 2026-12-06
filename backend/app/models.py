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


@dataclass
class Vulnerability:
    """One known vulnerability that affects one package version.

    Example: Vulnerability(id="GHSA-35jh-r3h4-6jhm", aliases=["CVE-2021-23337"],
             package_name="lodash", package_version="4.17.15", cvss_score=7.2,
             severity_label="High", fixed_version="4.17.21", ...)
    """

    id: str                      # GHSA / CVE / MAL id as OSV names it
    aliases: list[str]           # other ids for the same problem (the CVE id lives here)
    package_name: str
    package_version: str
    summary: str                 # one-line plain-English summary
    description: str             # longer explanation
    cvss_score: float | None     # 0-10, None if OSV gives no severity
    cvss_vector: str | None      # the raw code the score came from
    cvss_is_estimated: bool      # True if we only had a word like "HIGH", not a vector
    severity_label: str          # Critical / High / Medium / Low / Unknown
    fixed_version: str | None    # first version that removes the problem, if known
    epss_score: float | None = None  # 0-1 chance of real-world exploitation; filled in by Step 3

    @property
    def cve_ids(self) -> list[str]:
        """All CVE ids for this problem (needed to look up EPSS in Step 3).

        Example: id "GHSA-35jh-r3h4-6jhm", aliases ["CVE-2021-23337"] -> ["CVE-2021-23337"]
        """
        every_id = [self.id, *self.aliases]
        return sorted({one_id for one_id in every_id if one_id.startswith("CVE-")})
