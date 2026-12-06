# dependency_resolver.py: the one function the rest of the app calls.
# It decides: do we have a lockfile? If not, can we make one from package.json?
from app.models import DependencyResult
from app.parsing.errors import DependencyParseError
from app.parsing.lockfile_generator import generate_lockfile_from_package_json
from app.parsing.package_json_parser import parse_package_json
from app.parsing.package_lock_parser import parse_package_lock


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
        return parse_package_lock(generated_lockfile_text, fallback_package_json=package_json)

    raise DependencyParseError("Please provide a package.json or a package-lock.json to scan.")
