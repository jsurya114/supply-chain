# project_score.py: one grade for the whole project.
# Rule: the WORST package decides, plus a small bonus when many packages are risky.
# Why not an average: 100 clean packages would hide one critical one.
from app.config import PROJECT_RISKY_SHARE_MAX_BONUS, RISKY_PACKAGE_SCORE_THRESHOLD
from app.models import PackageRisk
from app.scoring.risk_formula import round_half_up


def calculate_project_score(package_risks: list[PackageRisk]) -> int:
    """Combine package scores into the project's 0-100 score.

    Example: worst package 61, and 3 of 51 packages are risky (score >= 30):
             61 + 10 * (3 / 51) = 61.6 -> 62
    An empty project scores 0. The result never goes above 100.
    """
    if not package_risks:
        return 0
    worst_score = max(risk.score for risk in package_risks)
    risky_count = sum(1 for risk in package_risks if risk.score >= RISKY_PACKAGE_SCORE_THRESHOLD)
    bonus = PROJECT_RISKY_SHARE_MAX_BONUS * risky_count / len(package_risks)
    return min(100, round_half_up(worst_score + bonus))


def count_incomplete(package_risks: list[PackageRisk]) -> int:
    """How many packages had a check that could not be done. Shown next to the project score so it never looks complete."""
    return sum(1 for risk in package_risks if risk.incomplete)
