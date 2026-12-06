# test_accuracy_live.py: the ACCURACY test from the brief, run against the real internet.
# It scans sample-project/ (deliberately outdated packages) and checks that:
#   1. well-known CVEs for those exact versions are found, and
#   2. our results match `npm audit` (the reference tool).
# Skipped by default. Run with:  pytest -m live -s
import shutil
import sys
from pathlib import Path

import pytest

from app.parsing.dependency_resolver import resolve_dependencies
from app.vulnerabilities.epss_finder import add_epss_scores
from app.vulnerabilities.vulnerability_finder import find_vulnerabilities

SAMPLE_PROJECT = Path(__file__).resolve().parents[2] / "sample-project"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

# Famous, long-published CVEs that definitely affect these exact versions.
EXPECTED_CVES = {
    "lodash@4.17.15": {"CVE-2021-23337", "CVE-2020-8203", "CVE-2020-28500"},
    "minimist@1.2.0": {"CVE-2021-44906", "CVE-2020-7598"},
    "handlebars@4.7.6": {"CVE-2021-23369"},
    "axios@0.21.1": {"CVE-2021-3749"},
    "express@4.17.1": {"CVE-2024-29041"},
}

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def findings() -> dict:
    dependencies = resolve_dependencies(lockfile_text=(SAMPLE_PROJECT / "package-lock.json").read_text())
    result = find_vulnerabilities(dependencies.packages)
    add_epss_scores(result)
    return result


def test_every_expected_cve_is_found(findings: dict) -> None:
    for package_key, expected_cves in EXPECTED_CVES.items():
        found_cves = {cve for item in findings[package_key] for cve in item.cve_ids}
        assert expected_cves <= found_cves, f"{package_key} is missing {expected_cves - found_cves}"


def test_every_finding_has_what_the_dashboard_needs(findings: dict) -> None:
    for vulnerabilities in findings.values():
        for item in vulnerabilities:
            assert item.summary or item.description
            assert item.severity_label in {"Critical", "High", "Medium", "Low", "Unknown"}
            assert item.cvss_score is None or 0 <= item.cvss_score <= 10
            assert item.epss_score is None or 0 <= item.epss_score <= 1


def test_the_known_fixed_versions_are_right(findings: dict) -> None:
    fixed_by_cve = {cve: item.fixed_version for item in findings["lodash@4.17.15"] for cve in item.cve_ids}
    assert fixed_by_cve["CVE-2021-23337"] == "4.17.21"
    assert fixed_by_cve["CVE-2020-8203"] == "4.17.19"


@pytest.mark.skipif(shutil.which("npm") is None, reason="npm is not installed")
def test_results_match_npm_audit() -> None:
    from compare_with_npm_audit import read_npm_advisories, run_npm_audit, run_our_scan, all_ids

    npm_advisories = read_npm_advisories(run_npm_audit(SAMPLE_PROJECT))
    ours = run_our_scan(SAMPLE_PROJECT)

    found = [pair for pair in npm_advisories if any(v.package_name == pair[0] and pair[1] in all_ids(v) for v in ours)]
    overlap = len(found) / len(npm_advisories)
    print(f"\nnpm audit: {len(npm_advisories)} advisories, ours: {len(ours)}, shared: {len(found)} ({overlap:.0%})")
    assert overlap >= 0.95, "we miss more than 5% of npm audit's advisories"
