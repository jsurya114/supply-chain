# package_lock_parser.py: read package-lock.json and produce the flat package
# list plus the parent -> child dependency tree.
#
# Lockfile v2/v3 lists every installed package under "packages", keyed by its
# folder path, e.g. "node_modules/express/node_modules/debug". That path matters:
# npm can install two versions of the same name, and a package uses the closest
# one found by walking UP the folders (like Node's own lookup).
from typing import Any

from app.config import NODE_MODULES_FOLDER, PACKAGE_DEPENDENCY_FIELDS, ROOT_DEPENDENCY_FIELDS, ROOT_NODE_NAME
from app.models import DependencyResult, Package
from app.parsing.errors import DependencyParseError
from app.parsing.json_loader import load_json_object


def find_installed_path(parent_path: str, dependency_name: str, lock_packages: dict[str, Any]) -> str | None:
    """Find which installed copy of `dependency_name` a package actually uses.

    Starts inside the parent's own node_modules, then walks up one level at a time.
    Returns the path (e.g. "node_modules/ms") or None if it is not installed
    (normal for optional or peer dependencies).

    Example: parent "node_modules/express/node_modules/debug", name "ms"
             tries ".../debug/node_modules/ms", then "node_modules/express/node_modules/ms",
             then "node_modules/ms".
    """
    current_folder = parent_path
    while True:
        candidate = f"{current_folder}/{NODE_MODULES_FOLDER}{dependency_name}" if current_folder else f"{NODE_MODULES_FOLDER}{dependency_name}"
        if candidate in lock_packages:
            return candidate
        if current_folder == "":
            return None
        current_folder = move_up_one_level(current_folder)


def move_up_one_level(folder_path: str) -> str:
    """Remove the last "node_modules/<name>" part of a path.

    Example: "node_modules/express/node_modules/debug" -> "node_modules/express"
             "node_modules/express" -> ""
    """
    last_node_modules_index = folder_path.rfind(NODE_MODULES_FOLDER)
    return folder_path[:last_node_modules_index].rstrip("/")


def get_package_name(path: str, entry: dict[str, Any]) -> str:
    """Work out the real package name for a lockfile entry.

    npm aliases (e.g. "my-lodash": "npm:lodash@4") store the real name in the
    entry's "name" field, and that is the name vulnerability databases know.

    Example: path "node_modules/@babel/core", entry {} -> "@babel/core"
    """
    if entry.get("name"):
        return str(entry["name"])
    return path.rsplit(NODE_MODULES_FOLDER, 1)[1]


def list_dependency_names(entry: dict[str, Any], field_names: list[str]) -> list[str]:
    """Collect dependency names from the given sections of a lockfile entry.

    Example: entry {"dependencies": {"ms": "2.0.0"}}, ["dependencies"] -> ["ms"]
    """
    names: set[str] = set()
    for field_name in field_names:
        section = entry.get(field_name, {})
        if isinstance(section, dict):
            names.update(section.keys())
    return sorted(names)


def load_lock_packages(lockfile_text: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Parse the lockfile and return (whole lockfile, its "packages" section).

    Raises DependencyParseError for invalid JSON or the old lockfile version 1.
    """
    lockfile = load_json_object(lockfile_text, "package-lock.json")
    lock_packages = lockfile.get("packages")

    if not isinstance(lock_packages, dict):
        if "dependencies" in lockfile:
            raise DependencyParseError(
                "This package-lock.json uses the old lockfile version 1. "
                "Run `npm install --package-lock-only` with npm 7 or newer, or upload package.json instead."
            )
        raise DependencyParseError("package-lock.json has no \"packages\" section, so there is nothing to scan.")
    return lockfile, lock_packages


def parse_package_lock(lockfile_text: str, fallback_package_json: dict[str, Any] | None = None) -> DependencyResult:
    """Build the package list and dependency tree from a package-lock.json.

    Takes: the lockfile text, and optionally a parsed package.json used only if
           the lockfile has no entry for the project itself.
    Returns: DependencyResult with every package (direct + transitive) and the tree.

    Example: a lockfile where the project asks for lodash 4.17.15 gives
             packages=[Package("lodash", "4.17.15", is_direct=True)] and
             tree={"(project)": ["lodash@4.17.15"], "lodash@4.17.15": []}.
    """
    lockfile, lock_packages = load_lock_packages(lockfile_text)
    root_entry = lock_packages.get("") or fallback_package_json or {}
    project_name = str(root_entry.get("name") or lockfile.get("name") or "unnamed-project")

    key_by_path, name_and_version_by_key = identify_installed_packages(lock_packages)
    tree, direct_keys = build_dependency_tree(root_entry, lock_packages, key_by_path)

    packages = [
        Package(name=name, version=version, is_direct=key in direct_keys)
        for key, (name, version) in name_and_version_by_key.items()
    ]
    packages.sort(key=lambda package: (package.name, package.version))
    return DependencyResult(project_name=project_name, packages=packages, tree=tree)


def identify_installed_packages(
    lock_packages: dict[str, Any],
) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """Give each installed folder its "name@version" identity.

    Returns: ({"node_modules/lodash": "lodash@4.17.15"}, {"lodash@4.17.15": ("lodash", "4.17.15")}).
    Link entries (workspaces) have no version of their own, so they are skipped.
    """
    key_by_path: dict[str, str] = {}
    name_and_version_by_key: dict[str, tuple[str, str]] = {}
    for path, entry in lock_packages.items():
        if path == "" or not isinstance(entry, dict) or not entry.get("version"):
            continue
        name = get_package_name(path, entry)
        version = str(entry["version"])
        key = f"{name}@{version}"
        key_by_path[path] = key
        name_and_version_by_key[key] = (name, version)
    return key_by_path, name_and_version_by_key


def build_dependency_tree(
    root_entry: dict[str, Any],
    lock_packages: dict[str, Any],
    key_by_path: dict[str, str],
) -> tuple[dict[str, list[str]], set[str]]:
    """Work out each package's children. Returns (tree, keys of the direct dependencies).

    Every installed package, and the project root, gets a sorted list of child keys.
    """
    tree: dict[str, set[str]] = {key: set() for key in key_by_path.values()}

    root_dependency_names = list_dependency_names(root_entry, ROOT_DEPENDENCY_FIELDS)
    direct_keys = collect_child_keys("", root_dependency_names, lock_packages, key_by_path)
    tree[ROOT_NODE_NAME] = set(direct_keys)

    for path, key in key_by_path.items():
        child_names = list_dependency_names(lock_packages[path], PACKAGE_DEPENDENCY_FIELDS)
        tree[key].update(collect_child_keys(path, child_names, lock_packages, key_by_path))

    return {parent: sorted(children) for parent, children in tree.items()}, direct_keys


def collect_child_keys(
    parent_path: str,
    dependency_names: list[str],
    lock_packages: dict[str, Any],
    key_by_path: dict[str, str],
) -> set[str]:
    """Turn dependency names into "name@version" keys, using the nearest installed copy.

    Names that are not installed (optional or peer dependencies) are skipped.
    Example: parent "", names ["lodash"] -> {"lodash@4.17.15"}
    """
    child_keys: set[str] = set()
    for dependency_name in dependency_names:
        installed_path = find_installed_path(parent_path, dependency_name, lock_packages)
        if installed_path is not None and installed_path in key_by_path:
            child_keys.add(key_by_path[installed_path])
    return child_keys
