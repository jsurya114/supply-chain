# test_risk_formula.py: checks R = 100 * (0.6 * CVSS/10 + 0.4 * EPSS) with real example values.
import pytest

from app.config import WEIGHT_CVSS, WEIGHT_EPSS
from app.scoring.risk_formula import calculate_package_score, risk_label_for_score, round_half_up, score_package
from tests.scoring_helpers import make_vulnerability


def test_part_1_weights_add_up_to_one() -> None:
    assert WEIGHT_CVSS + WEIGHT_EPSS == pytest.approx(1.0)


@pytest.mark.parametrize(
    "cvss, epss, expected_score",
    [
        (8.1, 0.20608, 57),     # lodash 4.17.15: 48.6 + 8.2 = 56.8
        (9.8, 0.04581, 61),     # minimist 1.2.0: severe but rarely exploited
        (10.0, 0.99999, 100),   # Log4Shell: worst on both counts
        (5.0, None, 30),        # no EPSS data counts as 0
        (None, 0.5, 20),        # no CVSS counts as 0
        (None, None, 0),        # clean package
    ],
)
def test_formula_with_real_values(cvss: float | None, epss: float | None, expected_score: int) -> None:
    assert calculate_package_score(cvss, epss) == expected_score


def test_a_severe_but_rarely_exploited_package_scores_below_a_moderate_widely_exploited_one() -> None:
    # This is WHY EPSS is in the formula.
    assert calculate_package_score(9.8, 0.01) < calculate_package_score(7.5, 0.97)


@pytest.mark.parametrize(
    "score, label",
    [(0, "Low"), (29, "Low"), (30, "Medium"), (59, "Medium"), (60, "High"), (79, "High"), (80, "Critical"), (100, "Critical")],
)
def test_label_boundaries_match_the_brief(score: int, label: str) -> None:
    assert risk_label_for_score(score) == label


def test_rounding_goes_up_at_half() -> None:
    assert round_half_up(56.5) == 57
    assert round_half_up(56.4) == 56


def test_package_uses_worst_severity_and_highest_exploit_chance() -> None:
    vulnerabilities = [
        make_vulnerability("a", 5.3, 0.07, "4.17.19"),
        make_vulnerability("b", 8.1, 0.03, "4.18.0"),
        make_vulnerability("c", 7.2, 0.20608, "4.17.21"),
    ]
    risk = score_package("lodash@4.17.15", "lodash", "4.17.15", True, vulnerabilities, ["lodash@4.17.15"])
    assert (risk.highest_cvss, risk.highest_epss) == (8.1, 0.20608)
    assert (risk.score, risk.label, risk.vulnerability_count) == (57, "Medium", 3)


def test_package_with_no_vulnerabilities_scores_zero() -> None:
    risk = score_package("express@4.17.1", "express", "4.17.1", True, [], ["express@4.17.1"])
    assert (risk.score, risk.label, risk.highest_cvss) == (0, "Low", None)
