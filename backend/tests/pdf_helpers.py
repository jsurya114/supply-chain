# pdf_helpers.py: made-up finished scans (the shape GET /api/scan/{id} returns) for the PDF report tests.
import copy
from typing import Any


def package(name: str, version: str = "1.0.0", **changes: Any) -> dict[str, Any]:
    """A fully checked, harmless package."""
    key = f"{name}@{version}"
    base = {
        "key": key, "name": name, "version": version, "is_direct": True, "score": 0, "label": "Low", "highest_cvss": None,
        "highest_epss": None, "vulnerability_count": 0, "introduced_via": [key], "flags": [], "malicious": None,
        "incomplete": False, "incomplete_reasons": [], "score_parts": [], "malware_checked": True, "registry_status": "complete",
    }
    return {**base, **changes}


def vulnerability(name: str, version: str = "1.0.0", vulnerability_id: str = "GHSA-aaaa-bbbb-cccc", **changes: Any) -> dict[str, Any]:
    base = {
        "id": vulnerability_id, "aliases": [], "cve_ids": [], "package_key": f"{name}@{version}", "package_name": name,
        "package_version": version, "summary": "A made-up problem", "description": "Longer text about the problem.",
        "cvss_score": 7.5, "cvss_vector": None, "cvss_is_estimated": False, "severity_label": "High", "epss_score": 0.03,
        "fixed_version": "1.0.1", "is_direct": True, "introduced_via": [f"{name}@{version}"],
    }
    return {**base, **changes}


def summary(**changes: Any) -> dict[str, Any]:
    base = {
        "project_score": 0, "project_label": "Low", "total_packages": 0, "vulnerable_packages": 0, "critical_issues": 0,
        "signals_checked": True, "malware_packages": 0, "incomplete_packages": 0, "unchecked_count": 0,
        "skipped_for_time_count": 0, "unavailable_count": 0, "partial_count": 0,
    }
    return {**base, **changes}


def scan(**changes: Any) -> dict[str, Any]:
    """A finished scan with nothing found and every check done (the 'zero findings' report)."""
    base = {
        "id": 7, "status": "completed", "stage": None, "error_message": None, "warning": None, "source": "package-lock.json",
        "project_name": "shop", "created_at": "2026-12-10T09:00:00+00:00", "completed_at": "2026-12-10T09:30:00+00:00",
        "summary": summary(total_packages=1), "packages": [package("left-pad")], "vulnerabilities": [], "fixes": [],
    }
    return {**base, **copy.deepcopy(changes)}


def old_scan() -> dict[str, Any]:
    """A scan made before the supply chain checks: every new field is empty."""
    lodash = package("lodash", "4.17.15", flags=None, malicious=None, incomplete=None, incomplete_reasons=None, score_parts=None,
                     malware_checked=None, registry_status=None, vulnerability_count=1, score=40, label="Medium", highest_cvss=7.5)
    return scan(
        packages=[lodash], vulnerabilities=[vulnerability("lodash", "4.17.15")],
        summary={"project_score": 40, "project_label": "Medium", "total_packages": 1, "vulnerable_packages": 1, "critical_issues": 0,
                 "signals_checked": False, "malware_packages": None, "incomplete_packages": None, "unchecked_count": None,
                 "skipped_for_time_count": None, "unavailable_count": None, "partial_count": None},
    )


def big_scan(count: int = 500) -> dict[str, Any]:
    """`count` packages in a chain-ish tree; each has a vulnerability, every 5th a warning sign, every 7th is not fully checked."""
    packages, vulnerabilities, fixes = [], [], []
    for index in range(count):
        name = f"package-{index}"
        parent = f"package-{index // 3 - 1}@1.0.0" if index >= 3 else None
        chain = [parent, f"{name}@1.0.0"] if parent else [f"{name}@1.0.0"]
        flags = [{"signal_id": "health_abandoned", "category": "health", "points": 0.15, "reason": f"No release for {index} years."}] if index % 5 == 0 else []
        incomplete = index % 7 == 0
        packages.append(package(
            name, flags=flags, incomplete=incomplete, registry_status="unavailable" if incomplete else "complete",
            incomplete_reasons=["The registry could not be reached."] if incomplete else [], vulnerability_count=1, score=index % 100,
            is_direct=parent is None, introduced_via=chain, highest_cvss=7.5,
        ))
        vulnerabilities.append(vulnerability(name, vulnerability_id=f"GHSA-{index:04d}", description="x" * 600, summary=None))
        fixes.append({
            "package_name": name, "current_version": "1.0.0", "fixed_version": "1.0.1", "action": "", "is_direct": parent is None,
            "introduced_via": chain, "vulnerability_ids": [f"GHSA-{index:04d}"], "unfixed_vulnerability_ids": [], "risk_score": index % 100, "priority": 1,
        })
    return scan(
        id=500, project_name="big-project", packages=packages, vulnerabilities=vulnerabilities, fixes=fixes,
        summary=summary(project_score=82, project_label="Critical", total_packages=count, vulnerable_packages=count,
                        critical_issues=3, incomplete_packages=count // 7 + 1, unavailable_count=count // 7 + 1),
    )
