# report_data.py: a finished scan (the dict GET /api/scan/{id} returns) -> a Report: plain data, in the order it is printed.
#
# There is no PDF code here, so the content rules are easy to test. They match the results page on purpose
# (frontend/src/utils/alerts.js and RiskOverview.jsx), including the rule that shapes everything:
#   "NEVER LOOK CLEAN": a missing, partial or unchecked result is never printed as "nothing found". An old scan says its
#   warning-sign checks were not run. A report with zero findings still says what was not checked and that a score is an estimate.
# Text is kept RAW here. The PDF writer cleans every piece of text (escapes) just before printing.
import re
from datetime import datetime
from dataclasses import dataclass, field
from typing import Any

from app.config import (
    PDF_FILE_NAME_MAX_LETTERS,
    PDF_MAX_ALERTS_PER_GROUP,
    PDF_MAX_DESCRIPTION_CHARACTERS,
    PDF_MAX_FIXES,
    PDF_MAX_MALWARE,
    PDF_MAX_ROUTES,
    PDF_MAX_VULNERABILITIES,
)

ROOT_LABEL = "Your project"
STRONG_SIGNALS = ("install_script_dangerous", "typosquat_lookalike_name", "health_new_package")
PUBLISHER_CHANGE = "health_publisher_changed"
SAFE_PACKAGE_NAME = re.compile(r"^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$", re.IGNORECASE)
SAFE_VERSION = re.compile(r"^\d+\.\d+\.\d+(-[0-9a-z.-]+)?(\+[0-9a-z.-]+)?$", re.IGNORECASE)

ADVICE = {
    "Critical": "Fix this now. Start with the first suggestion below.",
    "High": "This needs attention soon. Start with the first suggestion below.",
    "Medium": "Worth fixing in your next round of updates.",
    "Low": "Looking good. Keep your packages up to date.",
}
GROUP_TITLES = {
    "attention": ("Needs attention", "A dangerous install script, a look-alike name, or a brand-new package. Check these first."),
    "worth": ("Worth a look", "Weaker warning signs. They are hints for a human to check, not proof that a package is bad."),
    "info": ("Information", "A change of publisher on its own. Maintainers sometimes hand a package over, so check this is expected."),
    "unchecked": ("Not fully checked", "We could not finish every check for these packages, so no result is shown for them. This is not a clean result."),
}
EXPLAIN_NOT_FULLY_CHECKED = (
    "A package that is not fully checked is never shown as clean. If the malware lookup or the npm registry did not answer, "
    "or the scan ran out of time, the checks that depend on it were not done for that package. A missing result means "
    "'not checked', not 'nothing found'."
)
CLOSING_STATEMENT = (
    "These scores are risk estimates based on public vulnerability data (OSV.dev and FIRST.org EPSS) and on package facts "
    "from the npm registry. They are not proof that a package is unsafe or malicious, and a low score is not proof that a "
    "package is safe. Results can differ slightly from npm audit, and very new vulnerabilities may be missing."
)
OLDER_SCAN_NOTE = (
    "This is an older scan. The warning-sign checks (malware reports, install scripts, look-alike names and package health) "
    "were not run for it, so the score uses known vulnerabilities only. That is not the same as 'no warning signs'."
)


@dataclass
class Item:
    """One printed entry: a title line and some detail lines."""

    title: str
    lines: list[str] = field(default_factory=list)


@dataclass
class Group:
    title: str
    intro: str
    items: list[Item]
    hidden: int = 0  # entries over the row limit that are not printed


@dataclass
class Row:
    package: str
    vulnerability_id: str
    severity: str
    exploit_chance: str
    fixed_in: str
    description: str


@dataclass
class Report:
    scan_id: int
    project_name: str
    source: str
    date: str
    score_text: str
    verdict: list[str]
    counts: list[tuple[str, str]]
    malware: list[Item]
    malware_total: int
    malware_hidden: int
    notes: list[str]                      # older-scan note and similar: printed when present
    checks: list[str]                     # "About the checks": ALWAYS present, even with zero findings
    check_counts: list[Item]
    alert_groups: list[Group]
    vulnerabilities: list[Row]
    vulnerabilities_hidden: int
    vulnerabilities_total: int
    fixes: list[Item]
    fixes_hidden: int
    routes: list[Item]
    routes_hidden: int
    closing: str = CLOSING_STATEMENT


# ---------------------------------------------------------------- small formatting rules (same as the web page)
def plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def format_epss(epss: float | None) -> str:
    if epss is None:
        return "No data"
    percent = epss * 100
    return "<0.1%" if percent < 0.1 else f"{percent:.1f}%"


def format_cvss(score: float | None, is_estimated: bool) -> str:
    if score is None:
        return "Not rated"
    return f"{'~' if is_estimated else ''}{score:.1f}"


def build_fix_command(fix: dict[str, Any]) -> str | None:
    """The npm command for a fix, but ONLY when the name and version look completely normal (a name comes from the project)."""
    name, version = fix.get("package_name"), fix.get("fixed_version")
    if not version or not SAFE_PACKAGE_NAME.match(str(name)) or not SAFE_VERSION.match(str(version)):
        return None
    if fix.get("is_direct"):
        return f"npm install {name}@{version}"
    return f"npm pkg set 'overrides[{name}]={version}' && npm install"


def format_date(iso_text: str) -> str:
    """'2026-12-10T09:30:00+00:00' -> '10 Dec 2026, 09:30 UTC'. Text that is not a date is returned unchanged."""
    try:
        moment = datetime.fromisoformat(iso_text)
    except ValueError:
        return iso_text
    if moment.tzinfo is None:
        return moment.strftime("%d %b %Y, %H:%M")
    return moment.strftime("%d %b %Y, %H:%M UTC") if moment.utcoffset().total_seconds() == 0 else moment.strftime("%d %b %Y, %H:%M %z")


def report_file_name(project_name: str | None, scan_id: int) -> str:
    """A download name made only of letters, digits and dashes: 'report-my-shop-12.pdf'. Anything else becomes a dash."""
    letters = re.sub(r"[^A-Za-z0-9]+", "-", str(project_name or "")).strip("-")[:PDF_FILE_NAME_MAX_LETTERS].strip("-")
    return f"report-{letters + '-' if letters else ''}{int(scan_id)}.pdf"


# ---------------------------------------------------------------- alerts (same grouping as alerts.js)
def alert_level(package: dict[str, Any]) -> str | None:
    if package.get("malicious"):
        return "malware"
    ids = [flag["signal_id"] for flag in package.get("flags") or []]
    if not ids:
        return None
    if any(signal in STRONG_SIGNALS for signal in ids):
        return "attention"
    if all(signal == PUBLISHER_CHANGE for signal in ids):
        return "info"
    return "worth"


def group_packages(summary: dict[str, Any], packages: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]] | None:
    """None when the warning-sign checks were not run (an older scan): there is nothing to group."""
    if summary.get("signals_checked") is not True:
        return None
    groups: dict[str, list[dict[str, Any]]] = {"malware": [], "attention": [], "worth": [], "info": [], "unchecked": []}
    for package in packages:
        level = alert_level(package)
        if level:
            groups[level].append(package)
        elif package.get("incomplete") is True:
            groups["unchecked"].append(package)
    return groups


def checks_sentence(summary: dict[str, Any], groups: dict[str, list] | None) -> str:
    if summary.get("signals_checked") is not True:
        return "Warning-sign checks were not run for this older scan."
    incomplete = summary.get("incomplete_packages") or 0
    flagged = sum(len(groups[name]) for name in ("malware", "attention", "worth", "info")) if groups else 0
    gaps = f"{plural(incomplete, 'package', 'packages')} could not be fully checked, so this is not a clean result." if incomplete else ""
    if flagged == 0:
        return gaps if incomplete else "No warning signs found in the checks that ran."
    return gaps


def can_say_looks_good(summary: dict[str, Any], groups: dict[str, list] | None) -> bool:
    return (
        summary.get("signals_checked") is True
        and (summary.get("incomplete_packages") or 0) == 0
        and (summary.get("malware_packages") or 0) == 0
        and groups is not None
        and len(groups["malware"]) + len(groups["attention"]) == 0
    )


def advice_for(label: str, summary: dict[str, Any], groups: dict[str, list] | None) -> str | None:
    if label != "Low":
        return ADVICE.get(label)
    if can_say_looks_good(summary, groups):
        return ADVICE["Low"]
    if groups and len(groups["malware"]) + len(groups["attention"]) > 0:
        return "Check the Alerts section."
    return None


def check_counts(summary: dict[str, Any]) -> list[Item]:
    """The 'not fully checked' counts with a short meaning each. Only counts above zero. Empty for an older scan."""
    if summary.get("signals_checked") is not True:
        return []
    rows = [
        (summary.get("unchecked_count") or 0, lambda n: f"{plural(n, 'package', 'packages')} not checked for malware",
         "The malware lookup could not be done for these packages, so we cannot say they are free of malware reports."),
        (summary.get("unavailable_count") or 0, lambda n: f"Registry unavailable for {plural(n, 'package', 'packages')}",
         "The npm registry did not answer for these packages. Install-script and package-health checks were not done. The name check still ran."),
        (summary.get("partial_count") or 0, lambda n: f"Registry facts only partly read for {plural(n, 'package', 'packages')}",
         "The registry gave only some of the facts, so some install-script or package-health checks were skipped for these packages."),
        (summary.get("skipped_for_time_count") or 0, lambda n: f"{plural(n, 'package', 'packages')} skipped for time",
         "The scan stops asking the registry after its time limit. These packages were not checked for install scripts or package health."),
    ]
    return [Item(label(count), [meaning]) for count, label, meaning in rows if count > 0]


# ---------------------------------------------------------------- the sections
def malware_items(packages: list[dict[str, Any]]) -> tuple[list[Item], int]:
    """The malware findings (at most PDF_MAX_MALWARE) and how many there are in total."""
    items = []
    total = 0
    for package in packages:
        finding = package.get("malicious")
        if not finding:
            continue
        total += 1
        if len(items) >= PDF_MAX_MALWARE:
            continue
        lines = [f"Report ids: {', '.join(str(one) for one in finding.get('ids') or [])}"]
        if finding.get("summary"):
            lines.append(str(finding["summary"]))
        if finding.get("message"):
            lines.append(str(finding["message"]))
        lines += [f"Not fully checked: {reason}" for reason in package.get("incomplete_reasons") or []]
        items.append(Item(f"{package['name']}@{package['version']}: reported as malicious", lines))
    return items, total


def package_item(package: dict[str, Any]) -> Item:
    score = package.get("score")
    score_text = "0 (not fully checked)" if package.get("incomplete") and score == 0 else str(score)
    lines = [f"Score {score_text}. {'Direct' if package.get('is_direct') else 'Nested'} dependency."]
    lines += [f"Warning sign: {flag['reason']}" for flag in package.get("flags") or []]
    lines += [f"Not fully checked: {reason}" for reason in package.get("incomplete_reasons") or []]
    return Item(f"{package['name']}@{package['version']}", lines)


def alert_groups(groups: dict[str, list] | None) -> list[Group]:
    if not groups:
        return []
    result = []
    for name in ("attention", "worth", "info", "unchecked"):
        packages = groups[name]
        if not packages:
            continue
        title, intro = GROUP_TITLES[name]
        shown = packages[:PDF_MAX_ALERTS_PER_GROUP]
        result.append(Group(f"{title} ({len(packages)})", intro, [package_item(package) for package in shown], len(packages) - len(shown)))
    return result


def description_text(vulnerability: dict[str, Any]) -> str:
    """The summary if there is one, otherwise the start of the description. A shortened text says it was shortened."""
    text = str(vulnerability.get("summary") or vulnerability.get("description") or "").strip()
    if len(text) > PDF_MAX_DESCRIPTION_CHARACTERS:
        return f"{text[:PDF_MAX_DESCRIPTION_CHARACTERS].rstrip()}... (shortened)"
    return text


def vulnerability_rows(vulnerabilities: list[dict[str, Any]]) -> list[Row]:
    rows = []
    for vulnerability in vulnerabilities[:PDF_MAX_VULNERABILITIES]:
        score = format_cvss(vulnerability.get("cvss_score"), bool(vulnerability.get("cvss_is_estimated")))
        cve_ids = vulnerability.get("cve_ids") or []
        rows.append(Row(
            package=f"{vulnerability['package_name']}@{vulnerability['package_version']}",
            vulnerability_id=str(cve_ids[0] if cve_ids else vulnerability["id"]),
            severity=f"{vulnerability.get('severity_label') or 'Unrated'} ({score})",
            exploit_chance=format_epss(vulnerability.get("epss_score")),
            fixed_in=str(vulnerability.get("fixed_version") or "None yet"),
            description=description_text(vulnerability),
        ))
    return rows


def fix_items(fixes: list[dict[str, Any]]) -> list[Item]:
    items = []
    for fix in fixes[:PDF_MAX_FIXES]:
        if fix.get("fixed_version"):
            title = f"Upgrade {fix['package_name']} from {fix['current_version']} to {fix['fixed_version']}"
        else:
            title = f"No fix yet for {fix['package_name']} {fix['current_version']}"
        lines = [f"{'Direct' if fix.get('is_direct') else 'Nested'} dependency. Risk score {fix.get('risk_score')}."]
        if not fix.get("is_direct") and fix.get("introduced_via"):
            lines.append(f"Comes in through: {' > '.join(str(key) for key in fix['introduced_via'])}")
        command = build_fix_command(fix)
        if command:
            lines.append(f"Command: {command}")
            if not fix.get("is_direct"):
                lines.append(f"This forces every copy of {fix['package_name']} to the new version, so test your app afterwards.")
        elif fix.get("fixed_version"):
            lines.append("No command is shown because the package name or version looks unusual. Check it by hand.")
        if not fix.get("fixed_version"):
            lines.append("Consider replacing this package, or watch for an update.")
        unfixed = len(fix.get("unfixed_vulnerability_ids") or [])
        if fix.get("fixed_version") and unfixed:
            lines.append("1 other problem has no published fix." if unfixed == 1 else f"{unfixed} other problems have no published fix.")
        items.append(Item(title, lines))
    return items


def is_risky(package: dict[str, Any]) -> bool:
    return (package.get("vulnerability_count") or 0) > 0 or bool(package.get("malicious")) or bool(package.get("flags"))


def package_states(package: dict[str, Any]) -> str:
    states = []
    if package.get("malicious"):
        states.append("Malware")
    level = alert_level(package)
    states += {"attention": ["Needs attention"], "worth": ["Worth a look"], "info": ["Information"]}.get(level or "", [])
    if (package.get("vulnerability_count") or 0) > 0:
        cvss = package.get("highest_cvss")
        states.append("Vulnerable" if cvss is None else f"Vulnerable (CVSS {cvss})")
    if package.get("incomplete") is True:
        states.append("Not fully checked")
    return ", ".join(states)


def route_items(packages: list[dict[str, Any]]) -> tuple[list[Item], int]:
    """The shortest route to each risky package as one line: 'Your project > express@4 > accepts@1'. Worst packages first."""
    risky = sorted((package for package in packages if is_risky(package)), key=lambda p: (-(p.get("score") or 0), str(p["key"])))
    items = []
    for package in risky[:PDF_MAX_ROUTES]:
        chain = list(package.get("introduced_via") or [package["key"]])
        if chain[-1] != package["key"]:
            chain.append(package["key"])
        items.append(Item(f"{package['name']}@{package['version']} ({package_states(package)})", [" > ".join([ROOT_LABEL, *map(str, chain)])]))
    return items, max(0, len(risky) - len(items))


def count_rows(summary: dict[str, Any], groups: dict[str, list] | None, fixes: list[dict[str, Any]]) -> list[tuple[str, str]]:
    if groups is None:
        suspicious = "Not checked (older scan, checks not run)"
    else:
        suspicious = f"{len(groups['malware']) + len(groups['attention'])} (malware or strong warning signs), plus {len(groups['worth'])} worth a look"
    return [
        ("Total dependencies", f"{summary['total_packages']} (direct and nested)"),
        ("Vulnerable packages", f"{summary['vulnerable_packages']} (with a known issue)"),
        ("Critical issues", f"{summary['critical_issues']} (severity 9.0 or higher)"),
        ("Suspicious packages", suspicious),
        ("Fixes available", f"{sum(1 for fix in fixes if fix.get('fixed_version'))} (upgrades you can make now)"),
    ]


def verdict_lines(summary: dict[str, Any], groups: dict[str, list] | None) -> list[str]:
    vulnerable, total = summary["vulnerable_packages"], summary["total_packages"]
    if vulnerable == 0:
        lines = ["None of your packages has a known vulnerability."]
    else:
        lines = [f"{vulnerable} of {total} packages {'has' if vulnerable == 1 else 'have'} a known vulnerability."]
    sentence = checks_sentence(summary, groups)
    if sentence:
        lines.append(sentence)
    advice = advice_for(summary["project_label"], summary, groups)
    if advice:
        lines.append(advice)
    return lines


def checks_section(summary: dict[str, Any], groups: dict[str, list] | None) -> list[str]:
    """'About the checks': always printed, so even an empty report cannot read as a clean bill of health."""
    if summary.get("signals_checked") is not True:
        return [OLDER_SCAN_NOTE, EXPLAIN_NOT_FULLY_CHECKED]
    lines = []
    incomplete = summary.get("incomplete_packages") or 0
    if incomplete:
        lines.append(f"{plural(incomplete, 'package', 'packages')} could not be fully checked. See the counts and the 'Not fully checked' list.")
    else:
        lines.append("Every package was fully checked: malware lookup, npm registry facts, install scripts, look-alike names and package health.")
    nothing_found = (
        incomplete == 0 and summary["vulnerable_packages"] == 0 and groups is not None
        and all(not groups[name] for name in ("malware", "attention", "worth", "info"))
    )
    if nothing_found:
        lines.append(
            "No known vulnerabilities, malware reports or warning signs were found in the checks that ran. "
            "That is a result for these checks only: it is not a guarantee that the project is safe."
        )
    lines.append(EXPLAIN_NOT_FULLY_CHECKED)
    return lines


# ---------------------------------------------------------------- the whole report
def build_report(scan: dict[str, Any]) -> Report:
    """Make the Report for a FINISHED scan. Raises ValueError for one that is not finished (there is nothing to print)."""
    if scan.get("status") != "completed" or not scan.get("summary"):
        raise ValueError("The scan is not finished.")
    summary, packages = scan["summary"], scan.get("packages") or []
    groups = group_packages(summary, packages)
    vulnerabilities = scan.get("vulnerabilities") or []
    fixes = scan.get("fixes") or []
    routes, routes_hidden = route_items(packages)
    malware, malware_total = malware_items(packages) if groups is not None else ([], 0)
    notes = [OLDER_SCAN_NOTE] if groups is None else []
    if scan.get("warning"):
        notes.append(str(scan["warning"]))

    return Report(
        scan_id=scan["id"],
        project_name=str(scan.get("project_name") or scan.get("source") or "Unnamed project"),
        source=str(scan.get("source") or ""),
        date=format_date(str(scan.get("completed_at") or scan.get("created_at") or "")),
        score_text=f"{summary['project_score']} ({summary['project_label']})",
        verdict=verdict_lines(summary, groups),
        counts=count_rows(summary, groups, fixes),
        malware=malware,
        malware_total=malware_total,
        malware_hidden=malware_total - len(malware),
        notes=notes,
        checks=checks_section(summary, groups),
        check_counts=check_counts(summary),
        alert_groups=alert_groups(groups),
        vulnerabilities=vulnerability_rows(vulnerabilities),
        vulnerabilities_hidden=max(0, len(vulnerabilities) - PDF_MAX_VULNERABILITIES),
        vulnerabilities_total=len(vulnerabilities),
        fixes=fix_items(fixes),
        fixes_hidden=max(0, len(fixes) - PDF_MAX_FIXES),
        routes=routes,
        routes_hidden=routes_hidden,
    )
