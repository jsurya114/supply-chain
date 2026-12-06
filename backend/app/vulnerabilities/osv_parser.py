# osv_parser.py: read ONE OSV vulnerability record (a dict) and pull out what the
# dashboard needs. Pure functions, no network, so they are easy to test.
from typing import Any

from app.config import CVSS_SEVERITY_BANDS, OSV_ECOSYSTEM, SEVERITY_WORD_TO_ESTIMATED_SCORE
from app.models import Vulnerability
from app.vulnerabilities.cvss import calculate_cvss3_score
from app.vulnerabilities.versions import version_sort_key


def label_for_score(score: float | None) -> str:
    """Turn a 0-10 CVSS score into a word.

    Example: 7.2 -> "High", 9.8 -> "Critical", None -> "Unknown"
    """
    if score is None:
        return "Unknown"
    for lowest_score, label in CVSS_SEVERITY_BANDS:
        if score >= lowest_score:
            return label
    return "Unknown"


def pick_cvss(osv_record: dict[str, Any]) -> tuple[float | None, str | None, bool]:
    """Find the best severity: (score, vector, is_estimated).

    First choice: a CVSS v3 vector, converted to a number exactly.
    Fallback: a word like "HIGH" in database_specific, converted to an estimate.
    If neither exists (e.g. malicious-package reports) the score is None.

    Example: record with vector "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
             -> (7.2, "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", False)
    """
    for severity in osv_record.get("severity", []):
        vector = str(severity.get("score", ""))
        score = calculate_cvss3_score(vector)
        if score is not None:
            return score, vector, False

    severity_word = str(osv_record.get("database_specific", {}).get("severity", "")).upper()
    if severity_word in SEVERITY_WORD_TO_ESTIMATED_SCORE:
        return SEVERITY_WORD_TO_ESTIMATED_SCORE[severity_word], None, True
    return None, None, False


def list_fixed_ranges(osv_record: dict[str, Any], package_name: str) -> list[tuple[str, str]]:
    """List the (introduced, fixed) version pairs OSV gives for this npm package.

    Example: events [{"introduced": "0"}, {"fixed": "4.17.21"}] -> [("0", "4.17.21")]
    """
    fixed_ranges: list[tuple[str, str]] = []
    for affected in osv_record.get("affected", []):
        package = affected.get("package", {})
        if package.get("ecosystem") != OSV_ECOSYSTEM or package.get("name") != package_name:
            continue
        for version_range in affected.get("ranges", []):
            if version_range.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            introduced = "0"
            for event in version_range.get("events", []):
                if "introduced" in event:
                    introduced = str(event["introduced"])
                elif "fixed" in event:
                    fixed_ranges.append((introduced, str(event["fixed"])))
    return fixed_ranges


def find_fixed_version(osv_record: dict[str, Any], package_name: str, installed_version: str) -> str | None:
    """Find the version that fixes the problem for the INSTALLED version.

    A package can have several affected ranges (e.g. 3.x fixed in 3.2.1, 4.x fixed
    in 4.0.5), so we pick the range our installed version sits in.
    Example: installed "4.17.15", range 0 -> 4.17.21 gives "4.17.21".
    Returns None if OSV lists no fix (the package may be abandoned).
    """
    installed_key = version_sort_key(installed_version)
    if installed_key is None:
        return None

    fixed_ranges = list_fixed_ranges(osv_record, package_name)
    for introduced, fixed in fixed_ranges:
        introduced_key, fixed_key = version_sort_key(introduced), version_sort_key(fixed)
        if introduced_key and fixed_key and introduced_key <= installed_key < fixed_key:
            return fixed

    # Fallback: the nearest fix that is newer than what is installed.
    newer_fixes = [(version_sort_key(fixed), fixed) for _, fixed in fixed_ranges]
    newer_fixes = [(key, fixed) for key, fixed in newer_fixes if key and key > installed_key]
    return min(newer_fixes)[1] if newer_fixes else None


def build_vulnerability(osv_record: dict[str, Any], package_name: str, package_version: str) -> Vulnerability:
    """Turn a raw OSV record into our Vulnerability shape.

    Example: build_vulnerability(record_for_GHSA_35jh, "lodash", "4.17.15")
             -> Vulnerability(id="GHSA-35jh-r3h4-6jhm", cvss_score=7.2, fixed_version="4.17.21", ...)
    """
    cvss_score, cvss_vector, cvss_is_estimated = pick_cvss(osv_record)
    return Vulnerability(
        id=str(osv_record["id"]),
        aliases=[str(alias) for alias in osv_record.get("aliases", [])],
        package_name=package_name,
        package_version=package_version,
        summary=str(osv_record.get("summary", "")),
        description=str(osv_record.get("details", "")),
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cvss_is_estimated=cvss_is_estimated,
        severity_label=label_for_score(cvss_score),
        fixed_version=find_fixed_version(osv_record, package_name, package_version),
    )
