# risk_report.py: the one function the API calls for scoring (Stage 5 of the pipeline).
# Input: Step 1 (packages + tree) and Steps 2-3 (vulnerabilities with EPSS).
# Output: everything the dashboard shows: project score, package grades, fixes.
from app.models import DependencyResult, RiskReport, Vulnerability
from app.scoring.dependency_paths import count_dependents, find_shortest_chains
from app.scoring.fix_suggestions import build_fix_suggestions
from app.scoring.project_score import calculate_project_score
from app.scoring.risk_formula import risk_label_for_score, score_package


def build_risk_report(dependencies: DependencyResult, findings: dict[str, list[Vulnerability]]) -> RiskReport:
    """Grade every package, grade the project, and rank the fixes.

    Example: for a project whose worst package is minimist 1.2.0 (CVSS 9.8, EPSS 0.05)
             the report has project_label "High" and a fix "Upgrade minimist from 1.2.0 to 1.2.6."
    """
    chains = find_shortest_chains(dependencies.tree)

    package_risks = [
        score_package(
            key=package.key,
            name=package.name,
            version=package.version,
            is_direct=package.is_direct,
            vulnerabilities=findings.get(package.key, []),
            introduced_via=chains.get(package.key, [package.key]),
        )
        for package in dependencies.packages
    ]
    package_risks.sort(key=lambda risk: (-risk.score, risk.name, risk.version))

    project_score = calculate_project_score(package_risks)
    critical_issues = sum(
        1 for vulnerabilities in findings.values() for item in vulnerabilities if item.severity_label == "Critical"
    )

    return RiskReport(
        project_name=dependencies.project_name,
        project_score=project_score,
        project_label=risk_label_for_score(project_score),
        total_packages=len(dependencies.packages),
        vulnerable_packages=sum(1 for risk in package_risks if risk.vulnerability_count > 0),
        critical_issues=critical_issues,
        package_risks=package_risks,
        fixes=build_fix_suggestions(package_risks, findings, count_dependents(dependencies.tree)),
    )
