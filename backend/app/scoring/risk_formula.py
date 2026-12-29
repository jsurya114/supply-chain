# risk_formula.py: the package score.
#   R = 100 * (0.6 * CVSS/10 + 0.4 * EPSS)                          (Part 1, unchanged)
#       + 100 * (0.20 * behaviour + 0.15 * typosquat + 0.15 * health)   (Part 2: each group is 0 to 1; added on top)
#   capped at 100; a confirmed malware report (MAL- id) sets it to 100.
# With no warning flags the second line is 0, so every Part 1 score is exactly what it was.
# Weights come from config.py. Fully rule-based, so every number can be explained:
# "this package scored 57 because its worst vulnerability is 8.1/10 and the most
# likely-to-be-exploited one has a 21% chance."
import math

from app import config
from app.config import RISK_LABELS, WEIGHT_CVSS, WEIGHT_EPSS
from app.models import MaliciousFinding, PackageRisk, SignalChecks, SignalFlag, Vulnerability
from app.scoring.signal_score import build_score_parts, group_scores, incomplete_reasons, signal_points


def round_half_up(number: float) -> int:
    """Round 56.5 to 57 (Python's round() would give 56). Easier to explain.

    Example: round_half_up(56.8) -> 57
    """
    return math.floor(number + 0.5)


def risk_label_for_score(score: int) -> str:
    """Turn a 0-100 score into Low / Medium / High / Critical.

    Example: 29 -> "Low", 30 -> "Medium", 61 -> "High", 80 -> "Critical"
    """
    for lowest, highest, label in RISK_LABELS:
        if lowest <= score <= highest:
            return label
    return "Critical" if score > 100 else "Low"


def calculate_package_score(
    highest_cvss: float | None,
    highest_epss: float | None,
    behaviour: float = 0.0,
    typosquat: float = 0.0,
    health: float = 0.0,
) -> int:
    """Apply the formula. A missing number counts as 0 ("no known danger"); the three group marks run from 0 to 1.

    Example: calculate_package_score(8.1, 0.2061) -> 57
             calculate_package_score(10.0, 0.99999) -> 100   (Log4Shell)
             calculate_package_score(None, None) -> 0        (clean package)
             calculate_package_score(8.1, 0.20608, health=0.35) -> 62   (57 plus a small health hint)
    """
    cvss_part = (highest_cvss or 0.0) / 10
    epss_part = highest_epss or 0.0
    groups = {"behaviour": behaviour, "typosquat": typosquat, "health": health}
    clamped = {group: min(1.0, max(0.0, mark)) for group, mark in groups.items()}
    total = 100 * (WEIGHT_CVSS * cvss_part + WEIGHT_EPSS * epss_part) + signal_points(clamped)
    return round_half_up(min(100.0, total))


def score_package(
    key: str,
    name: str,
    version: str,
    is_direct: bool,
    vulnerabilities: list[Vulnerability],
    introduced_via: list[str],
    flags: list[SignalFlag] | None = None,
    malicious: MaliciousFinding | None = None,
    checks: SignalChecks | None = None,
) -> PackageRisk:
    """Grade one package from its vulnerabilities, its warning flags and any malware report.

    Uses the WORST severity and the HIGHEST exploit chance among its vulnerabilities,
    so one dangerous problem cannot be hidden by many harmless ones.
    `flags`, `malicious` and `checks` are left out by Part 1 callers: the score is then exactly the Part 1 score.
    `checks` says how complete the Part 2 checks were; if not fully, the package is marked incomplete (never plain "clean").
    """
    cvss_values = [item.cvss_score for item in vulnerabilities if item.cvss_score is not None]
    epss_values = [item.epss_score for item in vulnerabilities if item.epss_score is not None]
    highest_cvss = max(cvss_values) if cvss_values else None
    highest_epss = max(epss_values) if epss_values else None

    flags = list(flags or [])
    groups = group_scores(flags)
    score = calculate_package_score(highest_cvss, highest_epss, groups["behaviour"], groups["typosquat"], groups["health"])
    if malicious is not None:
        score = config.MALICIOUS_SCORE  # a confirmed malware report is the maximum, whatever else is known
    reasons = incomplete_reasons(checks)

    return PackageRisk(
        key=key,
        name=name,
        version=version,
        is_direct=is_direct,
        score=score,
        label=risk_label_for_score(score),
        highest_cvss=highest_cvss,
        highest_epss=highest_epss,
        vulnerability_count=len(vulnerabilities),
        introduced_via=introduced_via,
        score_parts=build_score_parts(highest_cvss, highest_epss, groups, malicious),
        flags=flags,
        malicious=malicious,
        incomplete=bool(reasons),
        incomplete_reasons=reasons,
        checks=checks,
    )
