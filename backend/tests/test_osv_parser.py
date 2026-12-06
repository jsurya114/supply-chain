# test_osv_parser.py: checks reading OSV records. The main fixture is the REAL OSV
# record for lodash CVE-2021-23337 (tests/sample_data/osv_GHSA-35jh-r3h4-6jhm.json).
import json
from pathlib import Path

from app.vulnerabilities.osv_parser import build_vulnerability, find_fixed_version, label_for_score, pick_cvss

LODASH_RECORD = json.loads((Path(__file__).parent / "sample_data" / "osv_GHSA-35jh-r3h4-6jhm.json").read_text())


def test_builds_a_full_vulnerability_from_a_real_record() -> None:
    vulnerability = build_vulnerability(LODASH_RECORD, "lodash", "4.17.15")
    assert vulnerability.id == "GHSA-35jh-r3h4-6jhm"
    assert vulnerability.cve_ids == ["CVE-2021-23337"]
    assert vulnerability.cvss_score == 7.2
    assert vulnerability.severity_label == "High"
    assert vulnerability.cvss_is_estimated is False
    assert vulnerability.fixed_version == "4.17.21"
    assert vulnerability.summary  # plain-English summary is present
    assert vulnerability.description


def test_severity_labels() -> None:
    assert label_for_score(9.8) == "Critical"
    assert label_for_score(7.2) == "High"
    assert label_for_score(5.3) == "Medium"
    assert label_for_score(2.0) == "Low"
    assert label_for_score(None) == "Unknown"


def test_a_severity_word_without_a_vector_becomes_a_marked_estimate() -> None:
    record = {"id": "GHSA-x", "database_specific": {"severity": "HIGH"}}
    assert pick_cvss(record) == (8.0, None, True)


def test_a_record_without_any_severity_has_no_score() -> None:
    assert pick_cvss({"id": "MAL-2024-1"}) == (None, None, False)


def test_cvss4_only_record_falls_back_to_the_severity_word() -> None:
    record = {
        "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
        "database_specific": {"severity": "CRITICAL"},
    }
    assert pick_cvss(record) == (9.5, None, True)


def make_record_with_two_ranges() -> dict:
    return {
        "id": "GHSA-two-ranges",
        "affected": [
            {
                "package": {"name": "demo", "ecosystem": "npm"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.5.1"}, {"introduced": "3.0.0"}, {"fixed": "3.2.0"}]}
                ],
            }
        ],
    }


def test_picks_the_fix_for_the_range_the_installed_version_is_in() -> None:
    record = make_record_with_two_ranges()
    assert find_fixed_version(record, "demo", "2.0.0") == "2.5.1"
    assert find_fixed_version(record, "demo", "3.1.0") == "3.2.0"


def test_no_fix_listed_gives_none() -> None:
    record = {"id": "x", "affected": [{"package": {"name": "demo", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
    assert find_fixed_version(record, "demo", "1.0.0") is None


def test_ignores_affected_entries_for_other_packages() -> None:
    assert find_fixed_version(make_record_with_two_ranges(), "other-package", "2.0.0") is None
