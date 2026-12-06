# fix_suggestions.py: turn vulnerabilities into a to-do list, most useful first.
# Example line: "Upgrade lodash from 4.17.15 to 4.17.21."
# Ordering = package risk score + bonuses for being widely used and close to the
# project (a direct dependency is the easiest one to upgrade and it can remove the
# risk of everything below it).
from app.config import FIX_BONUS_BY_DEPTH, FIX_BONUS_PER_DEPENDENT, FIX_MAX_DEPENDENTS_COUNTED
from app.models import FixSuggestion, PackageRisk, Vulnerability
from app.vulnerabilities.versions import version_sort_key


def pick_recommended_version(vulnerabilities: list[Vulnerability]) -> str | None:
    """Choose ONE version that fixes as many problems as possible: the highest fixed version.

    Example: problems fixed in 4.17.19, 4.17.21 and 4.18.0 -> "4.18.0" (fixes all three).
    Returns None if none of the problems has a published fix.
    """
    candidates = [
        (version_sort_key(item.fixed_version), item.fixed_version)
        for item in vulnerabilities
        if item.fixed_version and version_sort_key(item.fixed_version) is not None
    ]
    return max(candidates)[1] if candidates else None


def calculate_priority(risk: PackageRisk, dependents: int) -> float:
    """Score how urgent this fix is. Higher = earlier in the list.

    Example: risk score 57, needed by 2 packages, direct dependency (depth 1):
             57 + 3*2 + 5 = 68
    """
    depth = len(risk.introduced_via) or 99
    dependents_bonus = FIX_BONUS_PER_DEPENDENT * min(dependents, FIX_MAX_DEPENDENTS_COUNTED)
    depth_bonus = FIX_BONUS_BY_DEPTH.get(depth, 0)
    return float(risk.score + dependents_bonus + depth_bonus)


def write_action_text(risk: PackageRisk, fixed_version: str | None, unfixed_count: int) -> str:
    """Write the plain-English sentence for this fix.

    Example (transitive): "Upgrade ms from 2.0.0 to 2.1.3. It is not in your package.json: it comes in
    through express@4.17.1 > debug@2.6.9. Update express, or add an npm "overrides" entry for ms."
    """
    if fixed_version is None:
        return (
            f"No fixed version of {risk.name} ({risk.version}) has been published yet. "
            "Consider replacing it, or watch for an update."
        )

    action = f"Upgrade {risk.name} from {risk.version} to {fixed_version}."
    if not risk.is_direct:
        chain = " > ".join(risk.introduced_via[:-1])
        action += (
            f" It is not in your package.json: it comes in through {chain}."
            f' Update {risk.introduced_via[0].rsplit("@", 1)[0]}, or add an npm "overrides" entry for {risk.name}.'
        )
    if unfixed_count:
        action += f" {unfixed_count} other problem(s) have no published fix."
    return action


def build_fix_suggestions(
    package_risks: list[PackageRisk],
    findings: dict[str, list[Vulnerability]],
    dependents_by_key: dict[str, int],
) -> list[FixSuggestion]:
    """Make one suggestion per vulnerable package, sorted most urgent first.

    Takes: the package grades, the vulnerabilities per package, and how many packages need each one.
    Returns: [FixSuggestion, ...] with the highest priority first.
    """
    suggestions: list[FixSuggestion] = []

    for risk in package_risks:
        vulnerabilities = findings.get(risk.key, [])
        if not vulnerabilities:
            continue

        fixed_version = pick_recommended_version(vulnerabilities)
        fixed_ids = [item.id for item in vulnerabilities if item.fixed_version]
        unfixed_ids = [item.id for item in vulnerabilities if not item.fixed_version]

        suggestions.append(
            FixSuggestion(
                package_name=risk.name,
                current_version=risk.version,
                fixed_version=fixed_version,
                action=write_action_text(risk, fixed_version, len(unfixed_ids) if fixed_version else 0),
                is_direct=risk.is_direct,
                introduced_via=risk.introduced_via,
                vulnerability_ids=fixed_ids,
                unfixed_vulnerability_ids=unfixed_ids,
                risk_score=risk.score,
                priority=calculate_priority(risk, dependents_by_key.get(risk.key, 0)),
            )
        )

    return sorted(suggestions, key=lambda item: (-item.priority, item.package_name))
