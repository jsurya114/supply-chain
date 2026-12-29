# metadata_finder.py: the one function the rest of the app calls to get registry facts for every package.
#
# Librarian analogy: for each book on the list she walks to the archive, copies a few lines onto a card, and
# files the card. She never opens the book. If the archive is closed she hands back blank cards, and the list
# still gets finished.
#
# What makes it fast and polite:
#   - one request per package NAME (not per version), at most config.REGISTRY_MAX_WORKERS at the same time
#   - weekly downloads asked in bulk (128 names per request)
#   - answers remembered by (package, version), so a package seen before costs no request
#   - a time budget for the whole lookup, and a "stop asking" switch after a few failures in a row
# What makes it safe:
#   - names and versions are checked before they go into a web address
#   - failures never raise: the package keeps every field as None and is listed as "unavailable"
import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx

from app import config
from app.models import Package, PackageMetadata
from app.npm_registry.errors import PackageNotFound, RegistryError, RegistryUnavailable, RequestRejected, ResponseTooLarge
from app.npm_registry.metadata_parser import (
    build_empty_metadata,
    build_metadata_from_history,
    build_metadata_from_version_document,
    read_weekly_downloads,
)
from app.npm_registry.registry_requests import get_json
from app.vulnerabilities.cache import LookupCache, shared_cache

logger = logging.getLogger(__name__)


@dataclass
class RegistryLookup:
    """The result of asking the registry about a list of packages.

    metadata: one PackageMetadata for EVERY package, keyed like "lodash@4.17.21". Unknown facts are None.
    unavailable: the keys we could not ask about because the registry was down, slow or out of time.
                 Their cards are blank. The scan can show a note such as "registry data missing for 3 packages".
    partial: the keys whose package history was too big to download, so only the one-version facts are known.
             Their cards are NOT blank, but history signals (age, release count, maintainers) could not be checked.
    skipped_for_time: the part of `unavailable` we never asked about because the time budget ran out.
                      A scan must show this number, so skipped checks never look like a clean result.
    """

    metadata: dict[str, PackageMetadata]
    unavailable: list[str]
    partial: list[str] = field(default_factory=list)
    skipped_for_time: list[str] = field(default_factory=list)

    @property
    def skipped_for_time_count(self) -> int:
        return len(self.skipped_for_time)


class OutageGuard:
    """Decides when to stop asking: after the time budget runs out, or after several failures in a row.

    Without it, a registry outage would make every package wait through its own retries one after the other.
    Several worker threads share one guard, hence the lock.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._deadline = time.monotonic() + config.REGISTRY_TOTAL_BUDGET_SECONDS
        self._failures_in_a_row = 0
        self.skipped_for_time: set[str] = set()  # package names we never asked about because time ran out

    def should_stop(self) -> bool:
        with self._lock:
            out_of_time = time.monotonic() >= self._deadline
            return out_of_time or self._failures_in_a_row >= config.REGISTRY_FAILURES_BEFORE_GIVING_UP

    def skip_if_stopped(self, name: str) -> bool:
        """True if we must not ask about `name`. If the reason is the time budget, the name is written down."""
        if not self.should_stop():
            return False
        with self._lock:
            if time.monotonic() >= self._deadline:
                self.skipped_for_time.add(name)
        return True

    def record_success(self) -> None:
        with self._lock:
            self._failures_in_a_row = 0

    def record_failure(self) -> None:
        with self._lock:
            self._failures_in_a_row += 1


def find_package_metadata(
    packages: list[Package],
    cache: LookupCache | None = None,
    http_client: httpx.Client | None = None,
    now: datetime | None = None,
) -> RegistryLookup:
    """Get registry facts for every package. Never raises because of the registry.

    Takes: the package list from the dependency parser.
    `now` is only for tests; it is stamped on each card as `fetched_at`.
    Example: find_package_metadata([Package("lodash", "4.17.21", True)]).metadata["lodash@4.17.21"].release_count -> 117
    """
    cache = cache if cache is not None else shared_cache
    fetched_at = now or datetime.now(timezone.utc)
    unique_packages = {package.key: package for package in packages}

    metadata: dict[str, PackageMetadata] = {}
    not_checkable: list[str] = []
    versions_to_ask: dict[str, list[str]] = {}  # package name -> the versions of it we have not remembered
    for key, package in unique_packages.items():
        remembered = cache.get(("registry_metadata", package.name, package.version))
        if remembered is not None:
            metadata[key] = remembered
        elif not is_safe_to_request(package.name, package.version):
            # No request is made at all. It was not checked, so it is listed as unavailable and never looks clean.
            metadata[key] = build_empty_metadata(package.name, package.version, fetched_at)
            not_checkable.append(key)
        else:
            versions_to_ask.setdefault(package.name, []).append(package.version)

    unavailable: list[str] = list(not_checkable)
    skipped_for_time: list[str] = []
    if versions_to_ask:
        owns_client = http_client is None
        client = http_client if http_client is not None else httpx.Client()
        try:
            answers, skipped_names = ask_the_registry(versions_to_ask, client, fetched_at)
        finally:
            if owns_client:
                client.close()

        for (name, version), answer in answers.items():
            key = f"{name}@{version}"
            if answer is None:  # could not ask: leave a blank card and do NOT remember it, so the next scan tries again
                metadata[key] = build_empty_metadata(name, version, fetched_at)
                unavailable.append(key)
                if name in skipped_names:
                    skipped_for_time.append(key)
            else:
                metadata[key] = answer
                cache.set(("registry_metadata", name, version), answer)

    partial = sorted(key for key, card in metadata.items() if card.partial)
    return RegistryLookup(
        metadata=metadata, unavailable=sorted(unavailable), partial=partial, skipped_for_time=sorted(skipped_for_time)
    )


def is_safe_to_request(name: str, version: str) -> bool:
    """Only plain npm names and version numbers ever go into a web address."""
    return bool(re.fullmatch(config.PACKAGE_NAME_REGEX, name)) and bool(re.fullmatch(config.REGISTRY_VERSION_REGEX, version))


def ask_the_registry(
    versions_by_name: dict[str, list[str]], client: httpx.Client, fetched_at: datetime
) -> tuple[dict[tuple[str, str], PackageMetadata | None], set[str]]:
    """Ask about every (name, version). A card of None means "could not ask" (an outage or no time left).

    Also returns the names that were skipped because the time budget ran out.
    """
    guard = OutageGuard()
    downloads = look_up_weekly_downloads(list(versions_by_name), client, guard)

    def ask_about_one_name(name: str) -> dict[str, PackageMetadata | None]:
        try:
            return look_up_one_package(name, versions_by_name[name], downloads.get(name), client, guard, fetched_at)
        except Exception:  # noqa: BLE001 - a bug while reading one package must not stop the scan
            logger.exception("Reading the registry answer for %s failed.", name)
            return {version: None for version in versions_by_name[name]}

    results = run_in_parallel(ask_about_one_name, list(versions_by_name))
    cards = {(name, version): card for name, per_version in zip(versions_by_name, results) for version, card in per_version.items()}
    return cards, guard.skipped_for_time


def look_up_one_package(
    name: str, versions: list[str], weekly_downloads: int | None, client: httpx.Client, guard: OutageGuard, fetched_at: datetime
) -> dict[str, PackageMetadata | None]:
    """One request for the package's full history, which serves every version of it we need."""
    if guard.skip_if_stopped(name):
        return {version: None for version in versions}

    try:
        history = get_json(client, registry_address(name), config.REGISTRY_MAX_RESPONSE_BYTES)
    except PackageNotFound:
        guard.record_success()  # the registry answered; it just does not know this package
        return {version: build_empty_metadata(name, version, fetched_at, weekly_downloads) for version in versions}
    except RequestRejected as problem:
        # Refused is NOT "nothing to see": we could not check this package, so it must not look clean.
        logger.warning("npm registry refused the request for %s: %s", name, problem)
        guard.record_success()
        return {version: None for version in versions}
    except ResponseTooLarge:
        logger.info("The history of %s is too big to download; using the small one-version documents.", name)
        return look_up_versions_one_by_one(name, versions, weekly_downloads, client, guard, fetched_at)
    except RegistryUnavailable as problem:
        logger.warning("npm registry unavailable for %s: %s", name, problem)
        guard.record_failure()
        return {version: None for version in versions}

    if not isinstance(history, dict) or not isinstance(history.get("versions"), dict):
        logger.warning("npm registry gave an unexpected answer for %s (no list of versions).", name)
        guard.record_success()  # the registry IS reachable; a few odd packages must not switch off the checks of all the others
        return {version: None for version in versions}  # unavailable and not remembered; never a card that looks clean

    guard.record_success()
    return {
        version: build_metadata_from_history(name, version, history, weekly_downloads, fetched_at) for version in versions
    }


def look_up_versions_one_by_one(
    name: str, versions: list[str], weekly_downloads: int | None, client: httpx.Client, guard: OutageGuard, fetched_at: datetime
) -> dict[str, PackageMetadata | None]:
    """Fallback for a huge package history: the small document of each version. Fewer facts, but still some."""
    cards: dict[str, PackageMetadata | None] = {}
    for version in versions:
        if guard.skip_if_stopped(name):
            cards[version] = None
            continue
        try:
            document = get_json(client, registry_address(name, version), config.REGISTRY_VERSION_MAX_RESPONSE_BYTES)
        except PackageNotFound:
            # The package exists (its history was too big to read) but this version is not listed: incomplete, not clean.
            guard.record_success()
            cards[version] = build_empty_metadata(name, version, fetched_at, weekly_downloads, partial=True)
        except (RequestRejected, ResponseTooLarge) as problem:
            logger.warning("npm registry gave no usable answer for %s@%s: %s", name, version, problem)
            guard.record_success()
            cards[version] = None  # could not check: listed as unavailable, not shown as clean
        except RegistryUnavailable as problem:
            logger.warning("npm registry unavailable for %s@%s: %s", name, version, problem)
            guard.record_failure()
            cards[version] = None
        else:
            guard.record_success()
            cards[version] = build_metadata_from_version_document(name, version, document, weekly_downloads, fetched_at)
    return cards


def registry_address(name: str, version: str | None = None) -> str:
    """Example: ("@babel/core") -> "https://registry.npmjs.org/@babel%2Fcore"; with a version, ".../lodash/4.17.21"."""
    address = config.NPM_REGISTRY_URL + quote(name, safe="@")  # the "/" inside a scoped name must be written as %2F
    return f"{address}/{quote(version, safe='')}" if version else address  # the version can never add a path part


# ---------- weekly downloads ----------

def look_up_weekly_downloads(names: list[str], client: httpx.Client, guard: OutageGuard) -> dict[str, int | None]:
    """Weekly downloads per package name. A name we could not find out about is simply missing or None.

    Unscoped names go 128 at a time. Scoped names (@scope/name) are not accepted by the bulk request, so one by one.
    Downloads are a nice extra: if this fails, the packages still get all their other facts.
    """
    unscoped = [name for name in names if not name.startswith("@")]
    scoped = [name for name in names if name.startswith("@")]
    groups = [unscoped[start : start + config.NPM_DOWNLOADS_BULK_SIZE] for start in range(0, len(unscoped), config.NPM_DOWNLOADS_BULK_SIZE)]
    groups += [[name] for name in scoped]

    downloads_guard = OutageGuard()  # its own switch: a downloads problem must not stop the registry lookups, and vice versa

    def ask_about_one_group(group: list[str]) -> dict[str, int | None]:
        if downloads_guard.should_stop() or guard.should_stop():
            return {}
        try:
            answer = get_json(client, config.NPM_DOWNLOADS_URL + quote(",".join(group), safe="@/,"), config.REGISTRY_VERSION_MAX_RESPONSE_BYTES)
        except PackageNotFound:
            downloads_guard.record_success()
            return {}
        except RegistryError as problem:
            logger.warning("npm downloads unavailable: %s", problem)
            downloads_guard.record_failure()
            return {}
        downloads_guard.record_success()
        return read_downloads_answer(group, answer)

    found: dict[str, int | None] = {}
    for part in run_in_parallel(ask_about_one_group, groups, config.DOWNLOADS_MAX_WORKERS):
        found.update(part)
    return found


def read_downloads_answer(group: list[str], answer: Any) -> dict[str, int | None]:
    """One name gets {"downloads": 5, ...}. Several names get {"name": {"downloads": 5, ...}, "other": null}."""
    if len(group) == 1:
        return {group[0]: read_weekly_downloads(answer)}
    if not isinstance(answer, dict):
        return {}
    return {name: read_weekly_downloads(answer.get(name)) for name in group}


# ---------- running things side by side ----------

def run_in_parallel(function: Callable[[Any], Any], items: list[Any], max_workers: int | None = None) -> list[Any]:
    """Run `function` on every item with at most `max_workers` at the same time (default config.REGISTRY_MAX_WORKERS)."""
    with ThreadPoolExecutor(max_workers=max_workers or config.REGISTRY_MAX_WORKERS) as pool:
        return list(pool.map(function, items))
