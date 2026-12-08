# dependency_resolver.py: the one function the rest of the app calls.
# It decides: do we have a lockfile? If not, can we make one from package.json?
from typing import Any

from app.config import MAX_PROJECT_NAME_LENGTH
from app.models import DependencyResult
from app.parsing.errors import DependencyParseError
from app.parsing.lockfile_generator import generate_lockfile_from_package_json
from app.parsing.package_json_parser import parse_package_json
from app.parsing.package_lock_parser import parse_package_lock


def name_from_package_json(package_json: dict[str, Any]) -> str:
    """The project name to show for a package.json: its "name", or the file name if it has none.

    Example: {"name": "my-shop"} -> "my-shop", {} -> "package.json"
    """
    name = package_json.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()[:MAX_PROJECT_NAME_LENGTH]
    return "package.json"


def resolve_dependencies(
    package_json_text: str | None = None,
    lockfile_text: str | None = None,
) -> DependencyResult:
    """Return every direct and transitive dependency of a project.

    Takes: package.json text and/or package-lock.json text (at least one).
    Returns: DependencyResult (package list + parent -> child tree).
    Uses the lockfile when given (exact versions, no network needed). With only
    package.json it asks npm to generate a lockfile first.

    Example: resolve_dependencies(lockfile_text=open("package-lock.json").read())
    """
    package_json = parse_package_json(package_json_text) if package_json_text else None

    if lockfile_text:
        return parse_package_lock(lockfile_text, fallback_package_json=package_json)

    if package_json_text:
        generated_lockfile_text = generate_lockfile_from_package_json(package_json_text)
        result = parse_package_lock(generated_lockfile_text, fallback_package_json=package_json)
        # npm only saw our sanitised copy (named "scan-target"), so take the name from the real file.
        result.project_name = name_from_package_json(package_json)
        return result

    raise DependencyParseError("Please provide a package.json or a package-lock.json to scan.")
