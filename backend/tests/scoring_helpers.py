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
