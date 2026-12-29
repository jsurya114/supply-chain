# test_signal_scoring.py: Phase 2, Step 7. The full package score: Part 1 vulnerability points + signal points on top.
# Offline. The worked examples in the README are tests here, so the README numbers can never drift.
import logging
from itertools import product

import pytest

from app import config
from app.models import MaliciousFinding, SignalChecks, SignalFlag
from app.scoring.project_score import calculate_project_score, count_incomplete
from app.scoring.risk_formula import calculate_package_score, risk_label_for_score, round_half_up, score_package
from app.scoring.risk_report import build_risk_report
from app.scoring.signal_score import build_score_parts, explain_score, group_scores, signal_points
from app.signals import run_signals
from tests.card_fixture import load_recorded_cards
from tests.scoring_helpers import make_vulnerability
from tests.test_risk_report import FINDINGS, SAMPLE


def flag(signal_id: str, points: float) -> SignalFlag:
    return SignalFlag(signal_id, points, "a reason")


PUBLISHER_CHANGED = flag("health_publisher_changed", 0.35)
NO_PROVENANCE_ETC = flag("health_minor_signs", 0.05)
NEW_PACKAGE = flag("health_new_package", 0.30)
SQUAT_SWAPPED = flag("typosquat_lookalike_name", 0.9)
CURL_PIPE_SH = flag("install_script_dangerous", 0.9)


def score(vulnerabilities=(), flags=(), malicious=None, checks=None):
    return score_package("demo@1.0.0", "demo", "1.0.0", True, list(vulnerabilities), ["demo@1.0.0"], list(flags), malicious, checks)


def lodash_vulnerabilities():
    """The worst numbers of lodash 4.17.15 from our tests: CVSS 8.1, EPSS 0.20608."""
    return [make_vulnerability("GHSA-r5fr-rjxr-66jc", 8.1, 0.03067, "4.18.0"), make_vulnerability("GHSA-35jh-r3h4-6jhm", 7.2, 0.20608, "4.17.21")]


def a_malware_finding() -> MaliciousFinding:
    return MaliciousFinding("flatmap-stream", "0.1.1", ("MAL-2025-20690",), "Malicious code", (), "Known malicious package.")


# ---------- Part 1 is unchanged ----------

def old_formula(cvss: float | None, epss: float | None) -> int:
    """The Phase 1 formula, written out again here on purpose (an independent copy to compare against)."""
    return round_half_up(100 * (0.6 * ((cvss or 0.0) / 10) + 0.4 * (epss or 0.0)))


def test_with_no_flags_every_score_is_exactly_the_old_score() -> None:
    cvss_values = [None, 0.0, 1.0, 2.5, 4.3, 5.5, 6.1, 7.4, 8.1, 9.8, 10.0]
    epss_values = [None, 0.0, 0.00043, 0.03067, 0.20608, 0.5, 0.93, 0.99999, 1.0]

    for cvss, epss in product(cvss_values, epss_values):
        assert calculate_package_score(cvss, epss) == old_formula(cvss, epss), (cvss, epss)
        vulnerabilities = [make_vulnerability("a", cvss, epss, None)] if (cvss is not None or epss is not None) else []
        assert score(vulnerabilities).score == old_formula(cvss, epss), (cvss, epss)


def test_the_part_1_examples_still_hold() -> None:
    assert calculate_package_score(8.1, 0.2061) == 57
    assert calculate_package_score(10.0, 0.99999) == 100
    assert calculate_package_score(None, None) == 0


def test_the_part_1_weights_still_add_up_to_one_and_the_signal_weights_are_on_top() -> None:
    assert config.WEIGHT_CVSS + config.WEIGHT_EPSS == pytest.approx(1.0)
    assert sum(config.SIGNAL_GROUP_WEIGHTS.values()) == pytest.approx(0.5)  # NOT normalised: signals alone reach at most 50


# ---------- groups, caps, and monotonic ----------

def test_a_group_adds_its_flag_points_and_stops_at_one() -> None:
    groups = group_scores([PUBLISHER_CHANGED, NO_PROVENANCE_ETC, CURL_PIPE_SH, flag("install_script_too_long", 0.3)])

    assert groups == {"behaviour": 1.0, "typosquat": 0.0, "health": pytest.approx(0.4)}  # 0.9 + 0.3 is capped at 1


def test_signals_alone_can_reach_at_most_50_which_is_medium() -> None:
    everything = [flag("install_script_dangerous", 1.0), flag("typosquat_lookalike_name", 1.0), flag("health_new_package", 1.0)]

    assert score(flags=everything).score == 50
    assert risk_label_for_score(50) == "Medium"
    assert signal_points({"behaviour": 5, "typosquat": 5, "health": 5}) == pytest.approx(50)  # marks above 1 count as 1


def test_the_total_is_capped_at_100() -> None:
    assert score([make_vulnerability("a", 10.0, 1.0, None)], [flag("install_script_dangerous", 1.0)] * 3).score == 100
    assert calculate_package_score(10.0, 1.0, behaviour=9.0, typosquat=9.0, health=9.0) == 100  # a group mark above 1 counts as 1
    assert calculate_package_score(None, None, behaviour=-3.0) == 0                                  # below 0 counts as 0


def test_adding_a_flag_never_lowers_a_score() -> None:
    for cvss, epss in product([None, 4.3, 8.1, 10.0], [None, 0.05, 0.5, 1.0]):
        vulnerabilities = [make_vulnerability("a", cvss, epss, None)] if (cvss or epss) else []
        previous = score(vulnerabilities).score
        flags: list[SignalFlag] = []
        for extra in (NO_PROVENANCE_ETC, PUBLISHER_CHANGED, NEW_PACKAGE, SQUAT_SWAPPED, CURL_PIPE_SH):
            flags.append(extra)
            current = score(vulnerabilities, flags).score
            assert current >= previous, (cvss, epss, extra)
            previous = current


def test_rounding_is_half_up() -> None:
    assert round_half_up(62.5) == 63 and round_half_up(5.25) == 5 and round_half_up(13.5) == 14


def test_a_flag_with_an_unknown_id_adds_no_points_but_is_kept_and_logged(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        risk = score(flags=[flag("not_a_registered_signal", 0.9)])

    assert risk.score == 0 and len(risk.flags) == 1
    assert "not_a_registered_signal" in caplog.text


# ---------- the worked examples (also in the README) ----------

def test_example_lodash_4_17_15_has_no_signals_and_scores_57_medium() -> None:
    risk = score(lodash_vulnerabilities())

    assert (risk.score, risk.label) == (57, "Medium")
    assert [round(part.points, 1) for part in risk.score_parts] == [48.6, 8.2]


def test_example_the_same_lodash_with_a_publisher_flag_crosses_a_label_line() -> None:
    risk = score(lodash_vulnerabilities(), [PUBLISHER_CHANGED])

    assert (risk.score, risk.label) == (62, "High")  # 56.8 + 5.25 = 62.1: a small hint can cross a line, and the breakdown shows why
    assert [round(part.points, 2) for part in risk.score_parts] == [48.6, 8.24, 5.25]


def test_example_redux_with_only_the_handover_flag_scores_5_low() -> None:
    risk = score(flags=[PUBLISHER_CHANGED])

    assert (risk.score, risk.label) == (5, "Low") and risk.score_parts[0].points == pytest.approx(5.25)


def test_example_destroy_scores_6_low() -> None:
    assert score(flags=[PUBLISHER_CHANGED, NO_PROVENANCE_ETC]).score == 6  # health 0.40 -> 6.0


def test_example_a_made_up_squat_with_a_bad_script_and_new_scores_36_medium() -> None:
    risk = score(flags=[SQUAT_SWAPPED, CURL_PIPE_SH, NEW_PACKAGE])

    assert (risk.score, risk.label) == (36, "Medium")
    assert [round(part.points, 1) for part in risk.score_parts] == [18.0, 13.5, 4.5]  # behaviour, typosquat, health


def test_example_a_confirmed_malware_report_scores_100_critical_whatever_else_is_known() -> None:
    risk = score(flags=[], malicious=a_malware_finding())

    assert (risk.score, risk.label) == (100, "Critical")
    assert "MAL-2025-20690" in risk.score_parts[-1].detail
    assert score(lodash_vulnerabilities(), [PUBLISHER_CHANGED], malicious=a_malware_finding()).score == 100


def test_the_breakdown_lines_add_up_to_the_score_before_rounding() -> None:
    risk = score(lodash_vulnerabilities(), [PUBLISHER_CHANGED])

    assert round_half_up(sum(part.points for part in risk.score_parts)) == risk.score


def test_explain_score_writes_plain_lines(capsys: pytest.CaptureFixture[str]) -> None:
    lines = explain_score(score(lodash_vulnerabilities(), [PUBLISHER_CHANGED]))

    assert lines[0].startswith("Known vulnerabilities (severity): +48.6")
    assert lines[-1] == "Score: 62 (High)"
    assert explain_score(score()) == ["No vulnerabilities or warning signs found: +0.0", "Score: 0 (Low)"]
    assert "Health signals: +5.3 " in explain_score(score(flags=[PUBLISHER_CHANGED]))[0]  # 5.25 rounds half up, like the score
    incomplete = explain_score(score(checks=SignalChecks(registry="unavailable")))
    assert incomplete[0] == "Nothing found in the checks that could be done: +0.0" and "No vulnerabilities" not in " ".join(incomplete)


# ---------- never look clean ----------

def test_phase_1_callers_are_not_marked_incomplete() -> None:
    risk = score_package("a@1.0.0", "a", "1.0.0", True, [], ["a@1.0.0"])  # no flags, no checks: exactly the Part 1 call

    assert (risk.score, risk.incomplete, risk.incomplete_reasons, risk.flags, risk.malicious, risk.score_parts) == (0, False, [], [], None, [])


def test_complete_checks_are_not_incomplete() -> None:
    assert score(checks=SignalChecks(malware_checked=True, registry="complete")).incomplete is False


@pytest.mark.parametrize(
    "checks, expected_words",
    [
        (SignalChecks(malware_checked=False), "malware check could not be done"),
        (SignalChecks(registry="partial"), "part of the registry facts"),
        (SignalChecks(registry="unavailable"), "could not be reached"),
        (SignalChecks(registry="skipped"), "ran out of time"),
    ],
)
def test_a_check_that_could_not_be_done_makes_the_score_incomplete_never_a_plain_zero(checks: SignalChecks, expected_words: str) -> None:
    risk = score(checks=checks)

    assert risk.score == 0 and risk.incomplete is True  # the 0 is only what we could see
    assert expected_words in risk.incomplete_reasons[0]
    assert "INCOMPLETE" in explain_score(risk)[-2] and expected_words in explain_score(risk)[-1]


def test_every_reason_is_listed_when_several_checks_failed() -> None:
    assert len(score(checks=SignalChecks(malware_checked=False, registry="unavailable")).incomplete_reasons) == 2


# ---------- the project ----------

def test_a_project_with_no_signals_scores_exactly_as_before() -> None:
    plain = build_risk_report(SAMPLE, FINDINGS)
    with_empty_phase_2 = build_risk_report(SAMPLE, FINDINGS, {}, {}, {})

    assert (plain.project_score, plain.project_label) == (63, "High")  # the Part 1 number from test_risk_report.py
    assert plain.incomplete_packages == 0  # Part 1 callers: nothing was supposed to be checked
    assert with_empty_phase_2.project_score == 63
    assert [risk.score for risk in with_empty_phase_2.package_risks] == [risk.score for risk in plain.package_risks]


def test_once_phase_2_ran_a_package_with_no_check_record_counts_as_not_checked() -> None:
    """Silence is not "clean": empty maps mean no package was recorded as checked, so every package is incomplete."""
    report = build_risk_report(SAMPLE, FINDINGS, {}, {}, {})

    assert report.incomplete_packages == len(report.package_risks) == 9
    assert all(risk.checks == SignalChecks(malware_checked=False, registry="unavailable") for risk in report.package_risks)
    assert score_package("a@1", "a", "1", True, [], ["a@1"]).incomplete is False  # a direct Part 1 call is still not marked


def test_one_confirmed_malware_package_makes_the_project_100() -> None:
    report = build_risk_report(SAMPLE, FINDINGS, malicious_by_key={"express@4.17.1": a_malware_finding()})

    assert (report.project_score, report.project_label) == (100, "Critical")
    assert report.package_risks[0].key == "express@4.17.1" and report.package_risks[0].malicious is not None


def test_signal_points_count_in_the_project_score_and_the_risky_share() -> None:
    report = build_risk_report(SAMPLE, FINDINGS, flags_by_key={"debug@2.6.9": [SQUAT_SWAPPED, CURL_PIPE_SH, NEW_PACKAGE]})

    assert next(risk for risk in report.package_risks if risk.key == "debug@2.6.9").score == 36
    # worst is still ms 61; now 3 of 9 packages are risky (>= 30): 61 + 10 * 3 / 9 = 64.3 -> 64
    assert report.project_score == 64


def test_the_project_reports_how_many_packages_are_incomplete() -> None:
    down = SignalChecks(registry="unavailable")
    everything_else = {package.key: SignalChecks() for package in SAMPLE.packages}
    report = build_risk_report(SAMPLE, FINDINGS, checks_by_key={**everything_else, "debug@2.6.9": down, "ms@2.0.0": SignalChecks(malware_checked=False)})

    assert report.incomplete_packages == 2 and count_incomplete(report.package_risks) == 2
    assert calculate_project_score(report.package_risks) == 63  # incompleteness is shown beside the score, it does not change it


# ---------- real recorded packages ----------

def test_our_176_real_packages_score_zero_except_the_three_recorded_handovers() -> None:
    scores = {}
    for key, card in load_recorded_cards().items():
        risk = score(flags=run_signals(card))
        if risk.score:
            scores[key] = risk.score

    assert scores == {"destroy@1.0.4": 6, "redux@5.0.1": 5, "toidentifier@1.0.0": 6}  # all Low


def test_build_score_parts_lists_only_lines_that_added_points() -> None:
    assert build_score_parts(None, None, {"behaviour": 0.0, "typosquat": 0.0, "health": 0.0}, None) == []
    assert [part.label for part in build_score_parts(5.0, None, {"behaviour": 0.0, "typosquat": 0.5, "health": 0.0}, None)] == [
        "Known vulnerabilities (severity)", "Typosquat signals",
    ]
