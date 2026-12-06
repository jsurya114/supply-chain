# test_risk_report.py: Steps 1 + 2 + 3 + 4 together, on the sample lockfile (9 packages).
# Vulnerabilities are real-world-shaped: lodash numbers come from live OSV/EPSS data;
# the ms@2.0.0 entry is an invented example so a TRANSITIVE package is covered.
from pathlib import Path

from app.parsing.package_lock_parser import parse_package_lock
from app.scoring.risk_report import build_risk_report
from tests.scoring_helpers import make_vulnerability

SAMPLE = parse_package_lock((Path(__file__).parent / "sample_data" / "package-lock.json").read_text())

FINDINGS = {
    "lodash@4.17.15": [
        make_vulnerability("GHSA-p6mc-m468-83gw", 7.4, 0.05213, "4.17.19"),
        make_vulnerability("GHSA-35jh-r3h4-6jhm", 7.2, 0.20608, "4.17.21"),
        make_vulnerability("GHSA-r5fr-rjxr-66jc", 8.1, 0.03067, "4.18.0"),
    ],
    "ms@2.0.0": [make_vulnerability("GHSA-example", 9.8, 0.04581, "2.1.3")],
}


def test_summary_numbers_for_the_dashboard_cards() -> None:
    report = build_risk_report(SAMPLE, FINDINGS)
    assert report.project_name == "sample-app"
    assert report.total_packages == 9
    assert report.vulnerable_packages == 2
    assert report.critical_issues == 1  # the 9.8


def test_project_score_is_worst_package_plus_small_bonus() -> None:
    report = build_risk_report(SAMPLE, FINDINGS)
    # worst = ms 61; 2 of 9 packages risky -> 61 + 10*2/9 = 63.2 -> 63
    assert (report.project_score, report.project_label) == (63, "High")


def test_package_risks_are_listed_worst_first_and_include_how_they_got_in() -> None:
    report = build_risk_report(SAMPLE, FINDINGS)
    assert [risk.key for risk in report.package_risks[:2]] == ["ms@2.0.0", "lodash@4.17.15"]
    assert report.package_risks[0].introduced_via == ["express@4.17.1", "debug@2.6.9", "ms@2.0.0"]
    assert report.package_risks[0].is_direct is False


def test_fixes_are_ordered_by_priority() -> None:
    report = build_risk_report(SAMPLE, FINDINGS)
    # ms: 61 + 3 (needed by debug) + 1 (depth 3) = 65; lodash: 57 + 0 + 5 (direct) = 62
    assert [(fix.package_name, fix.priority) for fix in report.fixes] == [("ms", 65.0), ("lodash", 62.0)]
    assert report.fixes[1].action == "Upgrade lodash from 4.17.15 to 4.18.0."


def test_a_project_with_no_vulnerabilities_is_low_risk_with_no_fixes() -> None:
    report = build_risk_report(SAMPLE, {})
    assert (report.project_score, report.project_label, report.fixes) == (0, "Low", [])
    assert report.vulnerable_packages == 0
