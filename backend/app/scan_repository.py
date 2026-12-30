# scan_repository.py: saving and loading scans. All SQL for scans lives here, so the
# rest of the app never writes SQL.
import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import (
    SIGNALS_VERSION,
    STAGE_DONE,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_QUEUED,
    STATUS_RUNNING,
    STUCK_SCAN_MINUTES,
)
from app.models import PackageRisk, RiskReport, SignalChecks, Vulnerability


def current_time() -> str:
    """Now in UTC as text. Example: "2026-12-06T09:30:00+00:00"."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def create_scan(connection: sqlite3.Connection, source: str, user_id: int | None = None) -> int:
    """Create an empty "queued" scan and return its id (the ticket number).

    Example: create_scan(connection, "package-lock.json") -> 1
    """
    cursor = connection.execute(
        "INSERT INTO scans (user_id, source, status, created_at) VALUES (?, ?, ?, ?)",
        (user_id, source, STATUS_QUEUED, current_time()),
    )
    connection.commit()
    return int(cursor.lastrowid)


def update_stage(connection: sqlite3.Connection, scan_id: int, stage: str) -> None:
    """Record which stage the scan is in, e.g. "checking_vulnerabilities"."""
    connection.execute("UPDATE scans SET status = ?, stage = ? WHERE id = ?", (STATUS_RUNNING, stage, scan_id))
    connection.commit()


def mark_failed(connection: sqlite3.Connection, scan_id: int, message: str) -> None:
    """Record that the scan failed, with a friendly reason the user can read."""
    connection.execute(
        "UPDATE scans SET status = ?, error_message = ?, completed_at = ? WHERE id = ?",
        (STATUS_FAILED, message, current_time(), scan_id),
    )
    connection.commit()


def save_completed_scan(
    connection: sqlite3.Connection,
    scan_id: int,
    report: RiskReport,
    findings: dict[str, list[Vulnerability]],
    warning: str | None = None,
    signals_checked: bool = False,
) -> None:
    """Save the finished results in ONE transaction (all rows are saved, or none).

    Takes: the report from Step 4 and the vulnerabilities from Steps 2-3.
    `signals_checked=True` means the Part 2 checks (malware, registry facts, warning signs) were run for this scan: their
    results are saved too. Left False (Part 1 callers), those columns stay empty, which the API reads as "not run".
    """
    with connection:  # commits on success, rolls back if anything below fails
        connection.execute(
            """UPDATE scans SET status = ?, stage = ?, warning = ?, project_name = ?, project_score = ?,
               project_label = ?, total_packages = ?, vulnerable_packages = ?, critical_issues = ?,
               fixes_json = ?, signals_version = ?, completed_at = ? WHERE id = ?""",
            (
                STATUS_COMPLETED, STAGE_DONE, warning, report.project_name, report.project_score,
                report.project_label, report.total_packages, report.vulnerable_packages,
                report.critical_issues, json.dumps([asdict(fix) for fix in report.fixes]),
                SIGNALS_VERSION if signals_checked else None, current_time(), scan_id,
            ),
        )
        connection.executemany(
            """INSERT INTO packages (scan_id, package_key, name, version, is_direct, score, label,
               highest_cvss, highest_epss, vulnerability_count, introduced_via_json,
               incomplete, incomplete_reasons_json, score_parts_json, malware_checked, registry_status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_id, risk.key, risk.name, risk.version, int(risk.is_direct), risk.score, risk.label,
                    risk.highest_cvss, risk.highest_epss, risk.vulnerability_count, json.dumps(risk.introduced_via),
                    *phase_2_columns(risk, signals_checked),
                )
                for risk in report.package_risks
            ],
        )
        if signals_checked:
            save_signal_results(connection, scan_id, report.package_risks)
        connection.executemany(
            """INSERT INTO findings (scan_id, package_key, vulnerability_id, aliases_json, summary, description,
               cvss_score, cvss_vector, cvss_is_estimated, severity_label, epss_score, fixed_version)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_id, package_key, item.id, json.dumps(item.aliases), item.summary, item.description,
                    item.cvss_score, item.cvss_vector, int(item.cvss_is_estimated), item.severity_label,
                    item.epss_score, item.fixed_version,
                )
                for package_key, vulnerabilities in findings.items()
                for item in vulnerabilities
            ],
        )


def phase_2_columns(risk: PackageRisk, signals_checked: bool) -> tuple:
    """(incomplete, incomplete reasons, score breakdown, malware checked, registry status) for the packages row.
    All None for a scan that did not run the Part 2 checks. If a package has no check record in a scan that did, it is
    saved as NOT checked (fail closed), never as complete."""
    if not signals_checked:
        return (None, None, None, None, None)
    checks = risk.checks or SignalChecks(malware_checked=False, registry="unavailable")
    parts = [{"label": part.label, "points": part.points, "detail": part.detail} for part in risk.score_parts]
    incomplete = risk.incomplete or risk.checks is None
    reasons = risk.incomplete_reasons or (["The Part 2 checks were not recorded for this package."] if risk.checks is None else [])
    return (int(incomplete), json.dumps(reasons), json.dumps(parts), int(checks.malware_checked), checks.registry)


def save_signal_results(connection: sqlite3.Connection, scan_id: int, package_risks: list[PackageRisk]) -> None:
    """Save every warning flag and malware finding. Runs inside the caller's transaction."""
    from app.scoring.signal_score import default_category_of  # imported late: it loads every signal

    def category(signal_id: str) -> str:
        try:
            return default_category_of(signal_id)
        except KeyError:
            return "unknown"

    connection.executemany(
        "INSERT INTO signal_flags (scan_id, package_key, signal_id, category, points, reason) VALUES (?, ?, ?, ?, ?, ?)",
        [
            (scan_id, risk.key, flag.signal_id, category(flag.signal_id), flag.points, flag.reason)
            for risk in package_risks
            for flag in risk.flags
        ],
    )
    connection.executemany(
        "INSERT INTO malware_findings (scan_id, package_key, ids_json, summary, urls_json, message) VALUES (?, ?, ?, ?, ?, ?)",
        [
            (scan_id, risk.key, json.dumps(list(risk.malicious.ids)), risk.malicious.summary, json.dumps(list(risk.malicious.urls)), risk.malicious.message)
            for risk in package_risks
            if risk.malicious is not None
        ],
    )


def list_scans_for_user(connection: sqlite3.Connection, user_id: int, limit: int, offset: int) -> dict[str, Any]:
    """One page of a user's scan history, newest first, plus how many scans they have in total.

    Only the few fields the history list shows, not the packages and vulnerabilities.
    Example: list_scans_for_user(connection, 1, limit=20, offset=0) -> {"scans": [...], "total": 45}
    """
    total = connection.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (user_id,)).fetchone()[0]
    rows = connection.execute(
        """SELECT id, project_name, source, created_at, status, project_score, project_label, vulnerable_packages,
                  signals_version, (SELECT COUNT(*) FROM malware_findings WHERE scan_id = scans.id) AS malware_packages,
                  (SELECT COUNT(*) FROM packages WHERE scan_id = scans.id AND incomplete = 1) AS incomplete_packages
           FROM scans WHERE user_id = ?
           ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""",  # id breaks ties within the same second
        (user_id, limit, offset),
    ).fetchall()
    scans = [
        {
            "id": row["id"],
            # A scan that failed or is still running has no project name yet, so show what was scanned.
            "project_name": row["project_name"] or row["source"],
            "source": row["source"],
            "source_type": "github" if row["source"].startswith("https://github.com/") else "upload",
            "created_at": row["created_at"],
            "status": row["status"],
            "project_score": row["project_score"],  # None until the scan has completed
            "project_label": row["project_label"],
            "vulnerable_packages": row["vulnerable_packages"],
            "signals_checked": row["signals_version"] is not None,  # False = an older scan: the Part 2 checks were not run
            "malware_packages": row["malware_packages"] if row["signals_version"] is not None else None,
            # How many packages were not fully checked (None for an older scan, where "not checked" is unknown, never 0)
            "incomplete_packages": row["incomplete_packages"] if row["signals_version"] is not None else None,
        }
        for row in rows
    ]
    return {"scans": scans, "total": total}


def delete_scan_owned_by(connection: sqlite3.Connection, scan_id: int, user_id: int) -> str:
    """Delete one of the user's scans. Its packages and vulnerabilities are deleted with it.

    Returns "deleted", "not_found" (no such scan, or it is someone else's)
    or "still_running" (we do not pull a scan away while it is being worked on).
    """
    row = connection.execute(
        "SELECT status, created_at FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id)
    ).fetchone()
    if row is None:
        return "not_found"

    stuck_before = (datetime.now(timezone.utc) - timedelta(minutes=STUCK_SCAN_MINUTES)).isoformat(timespec="seconds")
    if row["status"] in (STATUS_QUEUED, STATUS_RUNNING) and row["created_at"] > stuck_before:
        return "still_running"

    with connection:
        connection.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id))
    return "deleted"


def get_scan_owned_by(connection: sqlite3.Connection, scan_id: int, user_id: int) -> dict[str, Any] | None:
    """Load a scan ONLY if it belongs to this user; otherwise None.

    A scan owned by someone else gives the same answer as a scan that does not exist,
    so nobody can learn which scan numbers are in use. Routes must use this one.
    """
    row = connection.execute("SELECT user_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None or row["user_id"] != user_id:
        return None
    return get_scan(connection, scan_id)


def get_scan(connection: sqlite3.Connection, scan_id: int) -> dict[str, Any] | None:
    """Load a scan in the exact shape the API returns. None if there is no such scan.

    NO ownership check: only for internal code and tests. Routes use get_scan_owned_by().
    While a scan is still running, "summary" is None and the lists are empty.
    """
    scan = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return None

    result: dict[str, Any] = {
        "id": scan["id"],
        "status": scan["status"],
        "stage": scan["stage"],
        "error_message": scan["error_message"],
        "warning": scan["warning"],
        "source": scan["source"],
        "project_name": scan["project_name"],
        "created_at": scan["created_at"],
        "completed_at": scan["completed_at"],
        "summary": None,
        "packages": [],
        "vulnerabilities": [],
        "fixes": [],
    }
    if scan["status"] != STATUS_COMPLETED:
        return result

    result["summary"] = {
        "project_score": scan["project_score"],
        "project_label": scan["project_label"],
        "total_packages": scan["total_packages"],
        "vulnerable_packages": scan["vulnerable_packages"],
        "critical_issues": scan["critical_issues"],
    }
    result["fixes"] = json.loads(scan["fixes_json"] or "[]")
    signals_checked = scan["signals_version"] is not None
    result["packages"] = load_packages(connection, scan_id, signals_checked)
    result["summary"].update(signals_summary(result["packages"], signals_checked))
    result["vulnerabilities"] = load_vulnerabilities(connection, scan_id, result["packages"])
    return result


def signals_summary(packages: list[dict[str, Any]], signals_checked: bool) -> dict[str, Any]:
    """The Part 2 numbers for the summary cards. For an older scan every count is None: "unknown", never 0."""
    if not signals_checked:
        return {
            "signals_checked": False, "malware_packages": None, "incomplete_packages": None, "unchecked_count": None,
            "skipped_for_time_count": None, "unavailable_count": None, "partial_count": None,
        }
    return {
        "signals_checked": True,
        "malware_packages": sum(1 for package in packages if package["malicious"] is not None),
        "incomplete_packages": sum(1 for package in packages if package["incomplete"]),
        "unchecked_count": sum(1 for package in packages if package["malware_checked"] is False),  # malware check not done
        "skipped_for_time_count": sum(1 for package in packages if package["registry_status"] == "skipped"),
        "unavailable_count": sum(1 for package in packages if package["registry_status"] == "unavailable"),
        "partial_count": sum(1 for package in packages if package["registry_status"] == "partial"),
    }


def load_packages(connection: sqlite3.Connection, scan_id: int, signals_checked: bool = False) -> list[dict[str, Any]]:
    """Every package of a scan, riskiest first.

    For a scan that ran the Part 2 checks each package also has its flags, malware finding, incomplete notes and score
    breakdown. For an older scan those fields are None (not []): "not checked" must never look like "nothing found".
    """
    rows = connection.execute(
        "SELECT * FROM packages WHERE scan_id = ? ORDER BY score DESC, name, version", (scan_id,)
    ).fetchall()
    flags_by_key = load_flags(connection, scan_id) if signals_checked else {}
    malware_by_key = load_malware(connection, scan_id) if signals_checked else {}
    packages = []
    for row in rows:
        package = {
            "key": row["package_key"],
            "name": row["name"],
            "version": row["version"],
            "is_direct": bool(row["is_direct"]),
            "score": row["score"],
            "label": row["label"],
            "highest_cvss": row["highest_cvss"],
            "highest_epss": row["highest_epss"],
            "vulnerability_count": row["vulnerability_count"],
            "introduced_via": json.loads(row["introduced_via_json"]),
            "flags": None, "malicious": None, "incomplete": None, "incomplete_reasons": None,
            "score_parts": None, "malware_checked": None, "registry_status": None,
        }
        if signals_checked:
            package.update(
                flags=flags_by_key.get(row["package_key"], []),
                malicious=malware_by_key.get(row["package_key"]),
                incomplete=bool(row["incomplete"]) if row["incomplete"] is not None else True,  # unknown = incomplete
                incomplete_reasons=json.loads(row["incomplete_reasons_json"] or "[]"),
                score_parts=[{**part, "points": round(part["points"], 2)} for part in json.loads(row["score_parts_json"] or "[]")],
                malware_checked=bool(row["malware_checked"]) if row["malware_checked"] is not None else False,
                registry_status=row["registry_status"] or "unavailable",
            )
        packages.append(package)
    return packages


def load_flags(connection: sqlite3.Connection, scan_id: int) -> dict[str, list[dict[str, Any]]]:
    """The warning flags of a scan, grouped by package, strongest first. `reason` is untrusted text."""
    flags: dict[str, list[dict[str, Any]]] = {}
    for row in connection.execute("SELECT * FROM signal_flags WHERE scan_id = ? ORDER BY points DESC, id", (scan_id,)):
        flags.setdefault(row["package_key"], []).append(
            {"signal_id": row["signal_id"], "category": row["category"], "points": row["points"], "reason": row["reason"]}
        )
    return flags


def load_malware(connection: sqlite3.Connection, scan_id: int) -> dict[str, dict[str, Any]]:
    """The malware findings of a scan, by package: {"flatmap-stream@0.1.1": {"ids": [...], "summary": ..., ...}}."""
    return {
        row["package_key"]: {
            "ids": json.loads(row["ids_json"]),
            "summary": row["summary"],
            "urls": json.loads(row["urls_json"]),
            "message": row["message"],
        }
        for row in connection.execute("SELECT * FROM malware_findings WHERE scan_id = ?", (scan_id,))
    }


def load_vulnerabilities(
    connection: sqlite3.Connection, scan_id: int, packages: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Every vulnerability of a scan with all the fields the table needs.

    Each row also carries "is_direct" and "introduced_via" (how it got in) from its package.
    Worst severity first; vulnerabilities without a score go last.
    """
    package_by_key = {package["key"]: package for package in packages}
    rows = connection.execute(
        "SELECT * FROM findings WHERE scan_id = ? ORDER BY cvss_score IS NULL, cvss_score DESC, vulnerability_id",
        (scan_id,),
    ).fetchall()

    vulnerabilities = []
    for row in rows:
        package = package_by_key[row["package_key"]]
        aliases = json.loads(row["aliases_json"])
        vulnerabilities.append(
            {
                "id": row["vulnerability_id"],
                "aliases": aliases,
                "cve_ids": sorted({one_id for one_id in [row["vulnerability_id"], *aliases] if one_id.startswith("CVE-")}),
                "package_key": row["package_key"],
                "package_name": package["name"],
                "package_version": package["version"],
                "summary": row["summary"],
                "description": row["description"],
                "cvss_score": row["cvss_score"],
                "cvss_vector": row["cvss_vector"],
                "cvss_is_estimated": bool(row["cvss_is_estimated"]),
                "severity_label": row["severity_label"],
                "epss_score": row["epss_score"],
                "fixed_version": row["fixed_version"],
                "is_direct": package["is_direct"],
                "introduced_via": package["introduced_via"],
            }
        )
    return vulnerabilities
