# test_project_score.py: the worst package decides; many risky packages add a small bonus.
from app.scoring.project_score import calculate_project_score
from tests.scoring_helpers import make_package_risk


def risks(*scores: int):
    return [make_package_risk(score, name=f"pkg{index}") for index, score in enumerate(scores)]


def test_empty_project_scores_zero() -> None:
    assert calculate_project_score([]) == 0


def test_one_critical_package_cannot_be_averaged_away() -> None:
    # 1 critical package among 100 clean ones: an average would be ~1, we still say 82.
    assert calculate_project_score(risks(80, *([0] * 99))) >= 80


def test_bonus_is_share_of_risky_packages() -> None:
    # worst 61; 2 of 9 packages are risky -> 61 + 10 * 2/9 = 63.2 -> 63
    assert calculate_project_score(risks(61, 57, 0, 0, 0, 0, 0, 0, 0)) == 63


def test_clean_project_has_no_bonus() -> None:
    assert calculate_project_score(risks(10, 5, 0)) == 10


def test_score_never_goes_above_100() -> None:
    assert calculate_project_score(risks(100, 100, 100)) == 100
    assert calculate_project_score(risks(95, 95, 95)) == 100  # 95 + 10 would be 105
