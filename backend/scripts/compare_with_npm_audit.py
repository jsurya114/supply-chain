# compare_with_npm_audit.py: runs `npm audit` AND our scanner on the same project and
# shows where they agree and disagree. Used for the accuracy test in the report.
#
# Usage (from the backend folder, needs internet):
#   PYTHONPATH=. .venv/bin/python scripts/compare_with_npm_audit.py ../sample-project
#
# We compare advisories per package, by id (GHSA-xxxx-xxxx-xxxx). Differences can
# happen: npm audit uses GitHub's advisory database, we use OSV.dev, and the two
# update at different times.
import json
import subprocess
import sys
from pathlib import Path

from app.models import Vulnerability
from app.parsing.dependency_resolver import resolve_dependencies
from app.vulnerabilities.epss_finder import add_epss_scores
from app.vulnerabilities.vulnerability_finder import find_vulnerabilities

# npm says "moderate"; we say "Medium". Same level, different word.
NPM_SEVERITY_TO_OURS = {"low": "Low", "moderate": "Medium", "high": "High", "critical": "Critical"}


def run_npm_audit(project_folder: Path) -> dict:
    """Run `npm audit --json` in the project folder and return its JSON answer.

    npm exits with code 1 when it finds vulnerabilities, so we read the output either way.
    """
    completed = subprocess.run(
        ["npm", "audit", "--json"], cwd=project_folder, capture_output=True, text=True, timeout=120
    )
    return json.loads(completed.stdout)


def read_npm_advisories(audit: dict) -> dict[tuple[str, str], str]:
    """List npm audit's advisories as {(package name, GHSA id): severity word}.

    Each advisory is a dict inside some package's "via" list, with a "url" like
    https://github.com/advisories/GHSA-35jh-r3h4-6jhm.
    Example: {("lodash", "GHSA-35jh-r3h4-6jhm"): "high"}
    """
    advisories: dict[tuple[str, str], str] = {}
    for vulnerability in audit.get("vulnerabilities", {}).values():
        for via in vulnerability["via"]:
            if isinstance(via, dict) and "url" in via:
                advisories[(via["name"], via["url"].rsplit("/", 1)[-1])] = via["severity"]
    return advisories


def run_our_scan(project_folder: Path) -> list[Vulnerability]:
    """Run our own pipeline (Steps 1-3) on the project's lockfile. Returns every vulnerability found."""
    lockfile_text = (project_folder / "package-lock.json").read_text()
    dependencies = resolve_dependencies(lockfile_text=lockfile_text)
    findings = find_vulnerabilities(dependencies.packages)
    add_epss_scores(findings)
    return [item for vulnerabilities in findings.values() for item in vulnerabilities]


def all_ids(vulnerability: Vulnerability) -> set[str]:
    """Every id one of our vulnerabilities is known by (its id plus its aliases)."""
    return {vulnerability.id, *vulnerability.aliases}


def main() -> None:
    project_folder = Path(sys.argv[1] if len(sys.argv) > 1 else "../sample-project").resolve()
    print(f"Project: {project_folder}\n")

    npm_advisories = read_npm_advisories(run_npm_audit(project_folder))
    our_vulnerabilities = run_our_scan(project_folder)

    # npm advisories we also found (same package, and the GHSA id is one of our ids)
    found_by_us = {}
    for (package_name, ghsa_id), npm_severity in npm_advisories.items():
        match = next((v for v in our_vulnerabilities if v.package_name == package_name and ghsa_id in all_ids(v)), None)
        if match is not None:
            found_by_us[(package_name, ghsa_id)] = match
    missing_from_ours = sorted(set(npm_advisories) - set(found_by_us))

    # our vulnerabilities npm did not report
    npm_ids_by_package: dict[str, set[str]] = {}
    for package_name, ghsa_id in npm_advisories:
        npm_ids_by_package.setdefault(package_name, set()).add(ghsa_id)
    extra_in_ours = sorted(
        (v.package_name, v.id) for v in our_vulnerabilities if not (all_ids(v) & npm_ids_by_package.get(v.package_name, set()))
    )

    same_severity = sum(
        1 for pair, match in found_by_us.items() if NPM_SEVERITY_TO_OURS.get(npm_advisories[pair]) == match.severity_label
    )

    print(f"npm audit advisories      : {len(npm_advisories)}")
    print(f"our vulnerabilities       : {len(our_vulnerabilities)}")
    print(f"found by both             : {len(found_by_us)}")
    print(f"only in npm audit         : {len(missing_from_ours)}  {missing_from_ours}")
    print(f"only in our scanner       : {len(extra_in_ours)}  {extra_in_ours}")
    print(f"same severity level       : {same_severity} of {len(found_by_us)} shared advisories")
    if npm_advisories:
        print(f"\nOf npm audit's advisories, we also found {len(found_by_us) / len(npm_advisories) * 100:.0f}%.")


if __name__ == "__main__":
    main()
