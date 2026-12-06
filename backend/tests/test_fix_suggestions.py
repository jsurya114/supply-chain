# test_fix_suggestions.py: the fix to-do list and its ordering.
from app.scoring.fix_suggestions import build_fix_suggestions, calculate_priority, pick_recommended_version
from tests.scoring_helpers import make_package_risk, make_vulnerability


def test_recommends_the_highest_fixed_version_so_one_upgrade_fixes_everything() -> None:
    vulnerabilities = [
        make_vulnerability("a", 7.4, 0.05, "4.17.19"),
        make_vulnerability("b", 7.2, 0.2, "4.17.21"),
        make_vulnerability("c", 8.1, 0.03, "4.18.0"),
    ]
    assert pick_recommended_version(vulnerabilities) == "4.18.0"


def test_versions_are_compared_as_numbers_not_text() -> None:
    vulnerabilities = [make_vulnerability("a", 5, 0, "4.17.9"), make_vulnerability("b", 5, 0, "4.17.21")]
    assert pick_recommended_version(vulnerabilities) == "4.17.21"


def test_no_fixes_published_gives_none() -> None:
    assert pick_recommended_version([make_vulnerability("a", 5, 0, None)]) is None


def test_direct_dependency_gets_a_simple_upgrade_sentence() -> None:
    risk = make_package_risk(57, name="lodash")
    risk.version = "4.17.15"
    risk.key = "lodash@4.17.15"
    findings = {"lodash@4.17.15": [make_vulnerability("a", 8.1, 0.2, "4.17.21")]}
    [suggestion] = build_fix_suggestions([risk], findings, {})
    assert suggestion.action == "Upgrade lodash from 4.17.15 to 4.17.21."
    assert suggestion.fixed_version == "4.17.21"
    assert suggestion.vulnerability_ids == ["a"]


def test_transitive_dependency_explains_how_it_got_in() -> None:
    risk = make_package_risk(61, name="ms", introduced_via=["express@4.17.1", "debug@2.6.9", "ms@1.0.0"])
    risk.version, risk.key = "2.0.0", "ms@2.0.0"
    findings = {"ms@2.0.0": [make_vulnerability("a", 9.8, 0.05, "2.1.3")]}
    [suggestion] = build_fix_suggestions([risk], findings, {})
    assert suggestion.action == (
        "Upgrade ms from 2.0.0 to 2.1.3. It is not in your package.json: it comes in through "
        'express@4.17.1 > debug@2.6.9. Update express, or add an npm "overrides" entry for ms.'
    )


def test_no_published_fix_says_so() -> None:
    risk = make_package_risk(40, name="abandoned")
    findings = {"abandoned@1.0.0": [make_vulnerability("a", 6.0, 0.1, None)]}
    [suggestion] = build_fix_suggestions([risk], findings, {})
    assert suggestion.fixed_version is None
    assert "No fixed version of abandoned" in suggestion.action
    assert suggestion.unfixed_vulnerability_ids == ["a"]


def test_partial_fix_mentions_what_stays_unfixed() -> None:
    risk = make_package_risk(40, name="demo")
    findings = {"demo@1.0.0": [make_vulnerability("fixed", 6.0, 0.1, "1.0.1"), make_vulnerability("open", 5.0, 0.1, None)]}
    [suggestion] = build_fix_suggestions([risk], findings, {})
    assert suggestion.vulnerability_ids == ["fixed"]
    assert suggestion.unfixed_vulnerability_ids == ["open"]
    assert "1 other problem(s) have no published fix" in suggestion.action


def test_clean_packages_get_no_suggestion() -> None:
    assert build_fix_suggestions([make_package_risk(0)], {"demo@1.0.0": []}, {}) == []


def test_priority_adds_bonuses_for_dependents_and_closeness() -> None:
    assert calculate_priority(make_package_risk(57), dependents=2) == 57 + 3 * 2 + 5  # direct, needed by 2
    far_away = make_package_risk(57, introduced_via=["a@1", "b@1", "c@1", "d@1", "demo@1.0.0"])
    assert calculate_priority(far_away, dependents=0) == 57  # depth 5, nobody needs it


def test_widely_used_package_is_fixed_before_a_slightly_riskier_isolated_one() -> None:
    isolated = make_package_risk(60, name="isolated", introduced_via=["a@1", "b@1", "c@1", "d@1", "isolated@1.0.0"])
    widely_used = make_package_risk(57, name="widely-used", introduced_via=["a@1", "widely-used@1.0.0"])
    findings = {risk.key: [make_vulnerability("x", 6.0, 0.1, "2.0.0")] for risk in (isolated, widely_used)}

    suggestions = build_fix_suggestions([isolated, widely_used], findings, {widely_used.key: 4})
    assert [item.package_name for item in suggestions] == ["widely-used", "isolated"]
