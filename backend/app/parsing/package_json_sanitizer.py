# package_json_sanitizer.py: make an untrusted package.json safe to give to npm.
#
# Why: a version like "git+https://10.0.0.5/x.git", "http://169.254.169.254/",
# "file:../../etc" or "npm:other@1" makes npm contact that address or read that
# path while resolving. That would let a stranger use our server to reach
# internal machines (SSRF). So we keep ONLY plain registry versions and rebuild
# a minimal package.json that contains nothing else.
import json
import re

from app.config import NPM_ALLOWED_DEPENDENCY_FIELDS
from app.parsing.errors import DependencyParseError
from app.parsing.json_loader import load_json_object

# Package names: lowercase letters, digits, - . _ ~ and an optional @scope/ prefix.
PACKAGE_NAME_PATTERN = re.compile(r"^(@[a-z0-9\-~][a-z0-9\-._~]*/)?[a-z0-9\-~][a-z0-9\-._~]*$")

# Registry versions and ranges only: digits, letters (for tags like "latest"),
# and the range symbols . - + * ^ ~ < > = | and spaces. No ":" "/" "@" "#" at all,
# which rules out git, http, file, link, npm: aliases and GitHub "user/repo".
VERSION_RANGE_PATTERN = re.compile(r"^[A-Za-z0-9.\-+*^~<>=| ]*$")


def is_plain_registry_version(version_range: object) -> bool:
    """True only for a normal npm version, range or tag.

    Examples: "^4.17.15" -> True, ">=1.2.3 <2" -> True, "latest" -> True,
              "git+https://evil.example/x.git" -> False, "file:../secret" -> False,
              "npm:other@1.0.0" -> False, "user/repo" -> False.
    """
    return isinstance(version_range, str) and VERSION_RANGE_PATTERN.match(version_range) is not None


def build_safe_package_json(package_json_text: str) -> str:
    """Rebuild a package.json that only contains safe dependency entries.

    Takes: the untrusted package.json text.
    Returns: JSON text with just the dependency sections, every entry validated.
    Raises DependencyParseError naming the first bad dependency.

    Example: '{"dependencies": {"lodash": "^4.17.15"}, "scripts": {"x": "rm -rf /"}}'
             -> '{"name": "scan-target", "version": "1.0.0", "dependencies": {"lodash": "^4.17.15"}}'
    """
    package_json = load_json_object(package_json_text, "package.json")
    safe_package_json: dict[str, object] = {"name": "scan-target", "version": "1.0.0"}

    for section_name in NPM_ALLOWED_DEPENDENCY_FIELDS:
        section = package_json.get(section_name)
        if section is None:
            continue
        if not isinstance(section, dict):
            raise DependencyParseError(f'"{section_name}" in package.json must be an object of name: version pairs.')

        safe_section: dict[str, str] = {}
        for dependency_name, version_range in section.items():
            if not PACKAGE_NAME_PATTERN.match(dependency_name):
                raise DependencyParseError(f'"{dependency_name}" in {section_name} is not a valid npm package name.')
            if not is_plain_registry_version(version_range):
                raise DependencyParseError(
                    f'"{dependency_name}" in {section_name} points to a URL, git repo, file or alias. '
                    "For safety only regular npm registry versions can be resolved; "
                    "upload package-lock.json to scan this project."
                )
            safe_section[dependency_name] = version_range
        safe_package_json[section_name] = safe_section

    return json.dumps(safe_package_json)
