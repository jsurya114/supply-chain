# supply_chain_checks.py: runs the Part 2 checks for one scan and turns the answers into what scoring needs.
#   malware reports (OSV MAL- ids)  ->  npm registry facts  ->  warning signs (run on each package's facts)
#
# Rule that shapes this file ("never look clean"): a check that could not be done is recorded as NOT done. A missing,
# skipped, partial or unchecked answer is never turned into "nothing found". If anything here crashes unexpectedly, the
# scan still finishes with its vulnerability results, but every package is marked unchecked.
import logging
from collections.abc import Callable
from dataclasses import dataclass, field

from app.config import STAGE_CHECKING_MALWARE, STAGE_LOOKING_FOR_WARNING_SIGNS, STAGE_READING_PACKAGE_FACTS
from app.malicious import find_malicious
from app.models import MaliciousFinding, Package, PackageMetadata, SignalChecks, SignalFlag
from app.npm_registry import find_package_metadata
from app.signals import run_signals_reporting_failures

logger = logging.getLogger(__name__)

CHECKS_CRASHED_WARNING = (
    "The supply chain checks (malware reports, package facts, warning signs) could not be completed, "
    "so these packages are marked as not fully checked. The vulnerability results above are still valid."
)


@dataclass
class SupplyChainResults:
    """Everything build_risk_report needs from the Part 2 checks, keyed by "name@version"."""

    flags_by_key: dict[str, list[SignalFlag]] = field(default_factory=dict)
    malicious_by_key: dict[str, MaliciousFinding] = field(default_factory=dict)
    checks_by_key: dict[str, SignalChecks] = field(default_factory=dict)
    warning: str | None = None


def registry_status_of(key: str, card: PackageMetadata, lookup) -> str:
    """"complete", "partial", "unavailable" or "skipped": how much the registry told us about this package."""
    if key in lookup.skipped_for_time:
        return "skipped"
    if key in lookup.unavailable:
        return "unavailable"
    if key in lookup.partial or card.partial:
        return "partial"
    return "complete"


def run_supply_chain_checks(packages: list[Package], on_stage: Callable[[str], None] | None = None) -> SupplyChainResults:
    """Run the three checks. Never raises, and each stage is isolated: if the registry lookup crashes, a malware finding
    already found is KEPT; if the malware check crashes, its packages are marked unchecked; if one signal crashes on one
    package, only that package is marked incomplete. Nothing that failed is ever recorded as "nothing found".
    """
    results = SupplyChainResults()

    def announce(stage: str) -> None:
        try:
            if on_stage is not None:
                on_stage(stage)
        except Exception:  # noqa: BLE001 - a progress message must never stop the checks
            logger.exception("Could not record the stage %s", stage)

    announce(STAGE_CHECKING_MALWARE)
    unchecked: set[str] | None = None  # None = the whole malware check crashed
    try:
        malware = find_malicious(packages)
        results.malicious_by_key = dict(malware.findings)
        unchecked = set(malware.unchecked)
    except Exception:  # noqa: BLE001 - see the docstring
        logger.exception("The malware check crashed")
        results.warning = CHECKS_CRASHED_WARNING

    announce(STAGE_READING_PACKAGE_FACTS)
    registry = None
    try:
        registry = find_package_metadata(packages)
    except Exception:  # noqa: BLE001
        logger.exception("The registry lookup crashed")
        results.warning = CHECKS_CRASHED_WARNING

    announce(STAGE_LOOKING_FOR_WARNING_SIGNS)
    for package in packages:
        card = (registry.metadata.get(package.key) if registry else None) or PackageMetadata(name=package.name, version=package.version)
        try:
            flags, failed_signals = run_signals_reporting_failures(card)  # the name check works even when the registry is down
        except Exception:  # noqa: BLE001
            logger.exception("The warning signs crashed on %s", package.key)
            results.warning = CHECKS_CRASHED_WARNING
            flags, failed_signals = [], ["all warning signs"]
        results.flags_by_key[package.key] = flags
        results.checks_by_key[package.key] = SignalChecks(
            malware_checked=unchecked is not None and package.key not in unchecked,
            registry=registry_status_of(package.key, card, registry) if registry else "unavailable",
            signals_failed=tuple(failed_signals),
        )
    return results
