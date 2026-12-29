# signal_score.py: turns the warning flags of Phase 2 into points, and explains every point.
#
# Report-card analogy: each group (behaviour, typosquat, health) is one extra subject. Its mark is the sum of its
# flags' points (0 to 1, capped at 1). The subject's weight says how many of the 100 points it can add.
# These points are ADDED to the Phase 1 vulnerability points, so old scores do not change (see config.py).
import logging
import math
from collections.abc import Callable, Iterable

from app import config
from app.models import MaliciousFinding, PackageRisk, ScorePart, SignalChecks, SignalFlag

logger = logging.getLogger(__name__)


def default_category_of(signal_id: str) -> str:
    """Which group a signal belongs to, asked from the shared signal checkpoint (imported late: it loads every signal)."""
    from app.signals import registry

    return registry.category_of(signal_id)


def group_scores(flags: Iterable[SignalFlag], category_of: Callable[[str], str] = default_category_of) -> dict[str, float]:
    """The mark (0 to 1) of every signal group: its flags' points added up, never above 1.

    Example: two health flags of 0.35 and 0.05 -> {"behaviour": 0.0, "typosquat": 0.0, "health": 0.4}
    A flag whose id is not registered is logged and left out of the points (it is still listed with the package).
    """
    totals = {group: 0.0 for group in config.SIGNAL_GROUP_WEIGHTS}
    for flag in flags:
        try:
            group = category_of(flag.signal_id)
        except KeyError:
            logger.warning("Flag %r belongs to no registered signal, so it adds no points.", flag.signal_id)
            continue
        if group in totals:
            totals[group] += flag.points
    return {group: min(1.0, total) for group, total in totals.items()}


def signal_points(groups: dict[str, float]) -> float:
    """Points (out of 100) the signal groups add on top of the vulnerability points."""
    marks = {group: min(1.0, max(0.0, groups.get(group, 0.0))) for group in config.SIGNAL_GROUP_WEIGHTS}  # a mark is 0 to 1, whatever is passed
    return 100 * sum(config.SIGNAL_GROUP_WEIGHTS[group] * marks[group] for group in config.SIGNAL_GROUP_WEIGHTS)


def build_score_parts(
    highest_cvss: float | None, highest_epss: float | None, groups: dict[str, float], malicious: MaliciousFinding | None
) -> list[ScorePart]:
    """The "why this score" lines, in order. Only lines that added points are listed. Points are NOT rounded here."""
    parts: list[ScorePart] = []
    if highest_cvss:
        parts.append(ScorePart("Known vulnerabilities (severity)", 100 * config.WEIGHT_CVSS * highest_cvss / 10,
                               f"worst CVSS {highest_cvss:g} of 10, weight {config.WEIGHT_CVSS}"))
    if highest_epss:
        parts.append(ScorePart("Known vulnerabilities (exploit chance)", 100 * config.WEIGHT_EPSS * highest_epss,
                               f"highest EPSS {highest_epss:.3f}, weight {config.WEIGHT_EPSS}"))
    for group, weight in config.SIGNAL_GROUP_WEIGHTS.items():
        mark = groups.get(group, 0.0)
        if mark > 0:
            parts.append(ScorePart(group.capitalize() + " signals", 100 * weight * mark, f"flags add up to {mark:g}, weight {weight}"))
    if malicious is not None:
        parts.append(ScorePart("Confirmed malware report", config.MALICIOUS_SCORE,
                               f"{', '.join(malicious.ids)}: the score is set to {config.MALICIOUS_SCORE}"))
    return parts


def incomplete_reasons(checks: SignalChecks | None) -> list[str]:
    """Why a package's Phase 2 checks are incomplete (empty list = complete, or Phase 2 checks were not run at all)."""
    if checks is None:
        return []
    reasons: list[str] = []
    if not checks.malware_checked:
        reasons.append("The malware check could not be done, so a known malicious package would not show here.")
    if checks.registry == "partial":
        reasons.append("Only part of the registry facts could be read, so some health and install-script checks were skipped.")
    elif checks.registry == "unavailable":
        reasons.append("The npm registry could not be reached, so health and install-script checks were not done.")
    elif checks.registry == "skipped":
        reasons.append("The registry lookup ran out of time before this package, so health and install-script checks were not done.")
    if checks.signals_failed:
        reasons.append(f"Some warning-sign checks failed to run ({', '.join(checks.signals_failed)}), so their result is unknown.")
    return reasons


def one_decimal(points: float) -> str:
    """Points written with one decimal, rounding half UP like the score itself (5.25 -> "5.3", not Python's "5.2")."""
    return f"{math.floor(points * 10 + 0.5) / 10:.1f}"


def explain_score(risk: PackageRisk) -> list[str]:
    """Plain-words lines that add up to the score. Example: ["Health signals: +5.3 (flags add up to 0.35, weight 0.15)", ..., "Score: 5 (Low)"]"""
    lines = [f"{part.label}: +{one_decimal(part.points)} ({part.detail})" for part in risk.score_parts]
    if not lines:
        # An incomplete package must not read as clean: say what was (not) checked.
        lines.append("Nothing found in the checks that could be done: +0.0" if risk.incomplete else "No vulnerabilities or warning signs found: +0.0")
    lines.append(f"Score: {risk.score} ({risk.label})" + (" - INCOMPLETE" if risk.incomplete else ""))
    lines.extend(f"Incomplete: {reason}" for reason in risk.incomplete_reasons)
    return lines
