# malicious_finder.py: which packages are KNOWN to be malicious?
#
# Analogy: the police keep a recall list of stolen goods. Finding a product on the list is a fact: "remove it".
# Not finding it only means "not on the list (yet)". We never guess that something looks suspicious here.
#
# How: OSV already tells us every report id for each package (the same answer the vulnerability check uses, and
# the same cache, so after a normal scan this costs no extra batch request). Ids starting with "MAL-" are malware
# reports. Every other id is an ordinary vulnerability and is ignored here.
#
# If OSV cannot be reached, the packages are listed as "unchecked". That must never be shown as "clean".
import logging
from dataclasses import dataclass, field

import httpx

from app import config
from app.models import MaliciousFinding, Package
from app.vulnerabilities.cache import LookupCache, shared_cache
from app.vulnerabilities.errors import VulnerabilityLookupError
from app.vulnerabilities.malicious_ids import is_malicious_id
from app.vulnerabilities.vulnerability_finder import get_record, look_up_vulnerability_ids

logger = logging.getLogger(__name__)


@dataclass
class MaliciousLookup:
    """The result of the malware check.

    findings: only the packages that ARE reported as malicious, keyed like "flatmap-stream@0.1.1".
    unchecked: the packages we could not check because OSV was unreachable. They are NOT known to be clean.
               A scan must show this count, the same way it shows skipped_for_time.
    """

    findings: dict[str, MaliciousFinding] = field(default_factory=dict)
    unchecked: list[str] = field(default_factory=list)

    @property
    def unchecked_count(self) -> int:
        return len(self.unchecked)


def find_malicious(
    packages: list[Package], cache: LookupCache | None = None, http_client: httpx.Client | None = None
) -> MaliciousLookup:
    """Check every package against OSV's malware reports. Never raises because of OSV.

    Example: find_malicious([Package("flatmap-stream", "0.1.1", False)]).findings["flatmap-stream@0.1.1"].ids
             -> ("MAL-2025-20690",)
    """
    cache = cache if cache is not None else shared_cache
    owns_client = http_client is None
    client = http_client if http_client is not None else httpx.Client()

    try:
        unique_packages = {package.key: package for package in packages}
        ids_by_key, unchecked = look_up_ids_where_possible(list(unique_packages.values()), cache, client)

        findings: dict[str, MaliciousFinding] = {}
        for key, vulnerability_ids in ids_by_key.items():
            finding = build_finding(unique_packages[key], vulnerability_ids, cache, client)
            if finding is not None:
                findings[key] = finding
        return MaliciousLookup(findings=findings, unchecked=sorted(unchecked))
    finally:
        if owns_client:
            client.close()


def look_up_ids_where_possible(
    packages: list[Package], cache: LookupCache, client: httpx.Client
) -> tuple[dict[str, list[str]], list[str]]:
    """Get the OSV ids per package. One failed batch only makes ITS packages unchecked, not the whole scan."""
    remembered = [package for package in packages if cache.get(("osv_ids", package.name, package.version)) is not None]
    to_ask = [package for package in packages if package not in remembered]

    ids_by_key: dict[str, list[str]] = {}
    unchecked: list[str] = []
    if remembered:
        ids_by_key.update(look_up_vulnerability_ids(remembered, cache, client))  # all from the cache: no request

    for start in range(0, len(to_ask), config.OSV_BATCH_SIZE):
        chunk = to_ask[start : start + config.OSV_BATCH_SIZE]
        try:
            ids_by_key.update(look_up_vulnerability_ids(chunk, cache, client))
        except VulnerabilityLookupError as problem:
            logger.warning("Malware check unavailable for %d packages: %s", len(chunk), problem)
            unchecked.extend(package.key for package in chunk)
    return ids_by_key, unchecked


def build_finding(
    package: Package, vulnerability_ids: list[str], cache: LookupCache, client: httpx.Client
) -> MaliciousFinding | None:
    """A MaliciousFinding if the package has at least one live MAL- report, otherwise None."""
    reports: list[tuple[str, str | None]] = []  # (id, summary)
    for vulnerability_id in sorted(set(vulnerability_ids)):
        if not is_malicious_id(vulnerability_id):
            continue
        try:
            record = get_record(vulnerability_id, cache, client)
        except VulnerabilityLookupError:
            reports.append((vulnerability_id, None))  # the id alone is proof enough; only the description is missing
            continue
        if isinstance(record, dict) and record.get("withdrawn"):
            continue  # OSV says this report was retracted
        reports.append((vulnerability_id, read_summary(record)))

    if not reports:
        return None
    return MaliciousFinding(
        name=package.name,
        version=package.version,
        ids=tuple(report_id for report_id, _ in reports),
        summary=next((summary for _, summary in reports if summary), None),
        urls=tuple(config.OSV_PAGE_URL.format(vuln_id=report_id) for report_id, _ in reports),
        message=config.MALICIOUS_MESSAGE,
    )


def read_summary(record: object) -> str | None:
    """The one-line description from the report. It comes from outside, so it is cut short and must be text."""
    if not isinstance(record, dict) or not isinstance(record.get("summary"), str) or not record["summary"].strip():
        return None
    return record["summary"].strip()[: config.MAX_MALWARE_SUMMARY_LENGTH]
