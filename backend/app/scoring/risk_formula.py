# risk_formula.py: the Part 1 package score.
#   R = 100 * (0.6 * CVSS/10 + 0.4 * EPSS)
# Weights come from config.py. Fully rule-based, so every number can be explained:
# "this package scored 57 because its worst vulnerability is 8.1/10 and the most
# likely-to-be-exploited one has a 21% chance."
import math

from app.config import RISK_LABELS, WEIGHT_CVSS, WEIGHT_EPSS
from app.models import PackageRisk, Vulnerability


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


def calculate_package_score(highest_cvss: float | None, highest_epss: float | None) -> int:
    """Apply the formula. A missing number counts as 0 ("no known danger").

    Example: calculate_package_score(8.1, 0.2061) -> 57
             calculate_package_score(10.0, 0.99999) -> 100   (Log4Shell)
             calculate_package_score(None, None) -> 0        (clean package)
    """
    cvss_part = (highest_cvss or 0.0) / 10
    epss_part = highest_epss or 0.0
    return round_half_up(100 * (WEIGHT_CVSS * cvss_part + WEIGHT_EPSS * epss_part))


def score_package(
    key: str, name: str, version: str, is_direct: bool, vulnerabilities: list[Vulnerability], introduced_via: list[str]
) -> PackageRisk:
    """Grade one package from its vulnerabilities.

    Uses the WORST severity and the HIGHEST exploit chance among its vulnerabilities,
    so one dangerous problem cannot be hidden by many harmless ones.
    """
    cvss_values = [item.cvss_score for item in vulnerabilities if item.cvss_score is not None]
    epss_values = [item.epss_score for item in vulnerabilities if item.epss_score is not None]
    highest_cvss = max(cvss_values) if cvss_values else None
    highest_epss = max(epss_values) if epss_values else None

    score = calculate_package_score(highest_cvss, highest_epss)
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
    )
