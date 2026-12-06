# scoring_helpers.py: small builders shared by the Step 4 tests.
from app.models import Package, PackageRisk, Vulnerability
from app.vulnerabilities.osv_parser import label_for_score


def make_vulnerability(
    vulnerability_id: str,
    cvss: float | None,
    epss: float | None,
    fixed_version: str | None,
    package_name: str = "demo",
    package_version: str = "1.0.0",
) -> Vulnerability:
    return Vulnerability(
        id=vulnerability_id, aliases=[], package_name=package_name, package_version=package_version,
        summary="", description="", cvss_score=cvss, cvss_vector=None, cvss_is_estimated=False,
        severity_label=label_for_score(cvss), fixed_version=fixed_version, epss_score=epss,
    )


def make_package_risk(score: int, name: str = "demo", introduced_via: list[str] | None = None) -> PackageRisk:
    chain = introduced_via or [f"{name}@1.0.0"]
    return PackageRisk(
        key=f"{name}@1.0.0", name=name, version="1.0.0", is_direct=len(chain) == 1, score=score,
        label="", highest_cvss=None, highest_epss=None, vulnerability_count=1, introduced_via=chain,
    )


# --- Shared sample data for the Step 5 tests ---
from pathlib import Path  # noqa: E402

SAMPLE_LOCKFILE_TEXT = (Path(__file__).parent / "sample_data" / "package-lock.json").read_text()

# What the pretend OSV "finds" in the sample lockfile (lodash numbers are real; ms@2.0.0 is an invented example).
SAMPLE_FINDINGS = {
    "lodash@4.17.15": [
        make_vulnerability("GHSA-p6mc-m468-83gw", 7.4, 0.05213, "4.17.19", "lodash", "4.17.15"),
        make_vulnerability("GHSA-35jh-r3h4-6jhm", 7.2, 0.20608, "4.17.21", "lodash", "4.17.15"),
        make_vulnerability("GHSA-r5fr-rjxr-66jc", 8.1, 0.03067, "4.18.0", "lodash", "4.17.15"),
    ],
    "ms@2.0.0": [make_vulnerability("GHSA-example", 9.8, 0.04581, "2.1.3", "ms", "2.0.0")],
}
