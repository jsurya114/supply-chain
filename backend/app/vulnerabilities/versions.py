# versions.py: compare npm versions like "4.17.15" and "4.17.21".
# Why not compare as text: as text "4.17.9" > "4.17.21", which is wrong.
import re

VERSION_PATTERN = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.\-]+))?(?:\+.*)?$")


def version_sort_key(version: str) -> tuple | None:
    """Turn a version into something Python can compare, or None if unreadable.

    Follows semver rules: 1.0.0-beta is OLDER than 1.0.0, and 4.17.9 < 4.17.21.
    Example: version_sort_key("4.17.9") < version_sort_key("4.17.21") -> True
    """
    match = VERSION_PATTERN.match(version.strip())
    if match is None:
        return None
    major, minor, patch, prerelease = match.groups()
    release_part = (int(major), int(minor or 0), int(patch or 0))
    if prerelease is None:
        return (*release_part, 1, ())  # a normal release sorts after any prerelease
    return (*release_part, 0, tuple(prerelease_part_key(part) for part in prerelease.split(".")))


def prerelease_part_key(part: str) -> tuple[int, int, str]:
    """Numbers sort before words, and numbers compare as numbers (beta.2 < beta.10)."""
    if part.isdigit():
        return (0, int(part), "")
    return (1, 0, part)
