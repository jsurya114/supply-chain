# metadata_parser.py: turns the registry's JSON into a PackageMetadata. No network in this file.
#
# The librarian analogy: the registry hands us a thick file; we copy a few facts onto a card.
# We only ever READ text and numbers. An install script is kept as plain text for a later step to look at.
# It is never run, and nothing in the file is ever imported or evaluated.
#
# The JSON comes from outside, so every reader checks the type of what it finds and shortens long text.
# Anything missing or odd becomes None ("unknown"); nothing in this file raises on bad input.
from datetime import datetime, timezone
from typing import Any

from app import config
from app.models import PackageMetadata


def build_metadata_from_history(
    name: str, version: str, history: Any, weekly_downloads: int | None, fetched_at: datetime
) -> PackageMetadata:
    """Fill in a card from a package's FULL history (the registry document for the whole package).

    Example: build_metadata_from_history("lodash", "4.17.21", <lodash document>, 190_000_000, now)
    """
    history = history if isinstance(history, dict) else {}
    versions = history.get("versions") if isinstance(history.get("versions"), dict) else {}
    publish_times = read_publish_times(history, versions)
    times = history.get("time") if isinstance(history.get("time"), dict) else {}
    oldest_version_time = min(publish_times.values()) if publish_times else None

    this_version = versions.get(version) if isinstance(versions.get(version), dict) else None
    version_fields = read_version_fields(this_version, history) if this_version is not None else {}
    version_not_listed = this_version is None  # this version is not in the history: its checks are incomplete, never "clean"

    return PackageMetadata(
        name=name,
        version=version,
        fetched_at=fetched_at,
        first_published=parse_time(times.get("created")) or oldest_version_time,  # "created" is the package's own birth date
        last_release=max(publish_times.values()) if publish_times else None,
        release_count=len(versions) if versions else None,
        maintainers=read_maintainers(history.get("maintainers")),
        previous_publisher=read_previous_publisher(version, publish_times, versions),
        partial=version_not_listed,
        weekly_downloads=weekly_downloads,
        **version_fields,
    )


def build_metadata_from_version_document(
    name: str, version: str, version_document: Any, weekly_downloads: int | None, fetched_at: datetime
) -> PackageMetadata:
    """Fill in a card from the small one-version document (used when the full history is too big to download).

    Only the facts about THIS version are known, so first release, last release, release count, maintainers
    and previous publisher stay None.
    """
    version_fields = read_version_fields(version_document, {}) if isinstance(version_document, dict) else {}
    return PackageMetadata(
        name=name, version=version, fetched_at=fetched_at, weekly_downloads=weekly_downloads, partial=True, **version_fields
    )


def build_empty_metadata(
    name: str, version: str, fetched_at: datetime, weekly_downloads: int | None = None, partial: bool = False
) -> PackageMetadata:
    """A card with nothing known: the registry is down, or has never heard of the package.

    `partial=True` is for a package the registry DOES know but whose version it could not show us.
    """
    return PackageMetadata(name=name, version=version, fetched_at=fetched_at, weekly_downloads=weekly_downloads, partial=partial)


# ---------- facts about one version ----------

def read_version_fields(version_document: dict[str, Any], history: dict[str, Any]) -> dict[str, Any]:
    """The facts that belong to one version: who published it, its install scripts, repository and provenance."""
    return {
        "publisher": read_publisher(version_document),
        "install_scripts": read_install_scripts(version_document),
        "install_scripts_truncated": install_scripts_were_cut(version_document),
        "repository_url": read_repository_url(version_document.get("repository"))
        or read_repository_url(history.get("repository")),
        "has_provenance": read_has_provenance(version_document),
    }


def read_publisher(version_document: Any) -> str | None:
    """Who published this version. Example: {"_npmUser": {"name": "jdalton"}} -> "jdalton"."""
    if not isinstance(version_document, dict) or not isinstance(version_document.get("_npmUser"), dict):
        return None
    return shorten_text(version_document["_npmUser"].get("name"))


def read_install_scripts(version_document: dict[str, Any]) -> dict[str, str]:
    """Only the scripts npm runs by itself during install. Example: {"postinstall": "node install.js"}."""
    scripts = version_document.get("scripts")
    if not isinstance(scripts, dict):
        return {}
    found: dict[str, str] = {}
    for script_name in config.INSTALL_SCRIPT_NAMES:
        text = scripts.get(script_name)
        if isinstance(text, str) and text.strip():
            found[script_name] = text[: config.MAX_SCRIPT_TEXT_LENGTH]
    return found


def install_scripts_were_cut(version_document: dict[str, Any]) -> bool:
    """True if any install script is longer than we keep. A very long install script is worth a look by itself."""
    scripts = version_document.get("scripts")
    if not isinstance(scripts, dict):
        return False
    return any(isinstance(scripts.get(name), str) and len(scripts[name]) > config.MAX_SCRIPT_TEXT_LENGTH for name in config.INSTALL_SCRIPT_NAMES)


def read_repository_url(repository: Any) -> str | None:
    """The registry writes it either as a text or as {"type": "git", "url": "..."}."""
    if isinstance(repository, dict):
        repository = repository.get("url")
    return shorten_text(repository)


def read_has_provenance(version_document: dict[str, Any]) -> bool | None:
    """True if npm holds a signed statement of which repository and build made this version."""
    distribution = version_document.get("dist")
    if not isinstance(distribution, dict):
        return None  # the document is not shaped as expected, so we do not know
    attestations = distribution.get("attestations")
    return isinstance(attestations, dict) and bool(attestations.get("provenance"))


# ---------- facts about the whole package ----------

def read_publish_times(history: dict[str, Any], versions: dict[str, Any]) -> dict[str, datetime]:
    """When each version was published. Example: {"4.17.20": datetime(2020, 8, 13), "4.17.21": datetime(2021, 2, 20)}."""
    times = history.get("time")
    if not isinstance(times, dict):
        return {}
    parsed = {version: parse_time(times.get(version)) for version in versions}
    return {version: moment for version, moment in parsed.items() if moment is not None}


def read_previous_publisher(version: str, publish_times: dict[str, datetime], versions: dict[str, Any]) -> str | None:
    """Who published the version released just before this one (by date). None for the first release."""
    if version not in publish_times:
        return None
    earlier = [(moment, other) for other, moment in publish_times.items() if moment < publish_times[version]]
    if not earlier:
        return None
    _, previous_version = max(earlier)
    return read_publisher(versions.get(previous_version))


def read_maintainers(maintainers: Any) -> list[str] | None:
    """The npm accounts allowed to publish. Example: [{"name": "jdalton"}] -> ["jdalton"]. Missing -> None."""
    if not isinstance(maintainers, list):
        return None
    names = [shorten_text(person.get("name")) for person in maintainers if isinstance(person, dict)]
    return [name for name in names if name][: config.MAX_MAINTAINERS_KEPT]


def read_weekly_downloads(answer: Any) -> int | None:
    """Read {"downloads": 190552547, ...} from the downloads API. Anything else -> None."""
    if not isinstance(answer, dict):
        return None
    downloads = answer.get("downloads")
    if isinstance(downloads, bool) or not isinstance(downloads, int) or downloads < 0:
        return None
    return downloads


# ---------- small helpers ----------

def parse_time(text: Any) -> datetime | None:
    """"2012-04-23T16:37:11.912Z" -> a date and time. Anything unreadable -> None."""
    if not isinstance(text, str):
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def shorten_text(value: Any) -> str | None:
    """Keep text (cut to a safe length). Not text, or empty -> None."""
    if not isinstance(value, str) or not value.strip():
        return None
    return value[: config.MAX_TEXT_LENGTH]
