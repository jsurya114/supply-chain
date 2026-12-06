# package_json_parser.py: read package.json and list the dependencies the
# project asked for itself (its "direct" dependencies).
from typing import Any

from app.config import ROOT_DEPENDENCY_FIELDS
from app.parsing.json_loader import load_json_object


def parse_package_json(package_json_text: str) -> dict[str, Any]:
    """Validate package.json text and return it as a dict.

    Example: parse_package_json('{"name": "demo"}') -> {"name": "demo"}
    Raises DependencyParseError if the text is not a JSON object.
    """
    return load_json_object(package_json_text, "package.json")


def list_direct_dependency_names(package_json: dict[str, Any]) -> list[str]:
    """Return the names of every dependency the project lists itself.

    Takes: a parsed package.json dict.
    Returns: sorted names from dependencies, devDependencies and optionalDependencies.
    Example: {"dependencies": {"lodash": "^4.17.15"}, "devDependencies": {"jest": "^29"}}
             -> ["jest", "lodash"]
    """
    names: set[str] = set()
    for field_name in ROOT_DEPENDENCY_FIELDS:
        section = package_json.get(field_name, {})
        if isinstance(section, dict):
            names.update(section.keys())
    return sorted(names)
