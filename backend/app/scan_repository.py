# scan_repository.py: saving and loading scans. All SQL for scans lives here, so the
# rest of the app never writes SQL.
import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import (
    STAGE_DONE,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_QUEUED,
    STATUS_RUNNING,
    STUCK_SCAN_MINUTES,
)
from app.models import RiskReport, Vulnerability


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
) -> None:
    """Save the finished results in ONE transaction (all rows are saved, or none).

    Takes: the report from Step 4 and the vulnerabilities from Steps 2-3.
    """
    with connection:  # commits on success, rolls back if anything below fails
        connection.execute(
            """UPDATE scans SET status = ?, stage = ?, warning = ?, project_name = ?, project_score = ?,
               project_label = ?, total_packages = ?, vulnerable_packages = ?, critical_issues = ?,
               fixes_json = ?, completed_at = ? WHERE id = ?""",
            (
                STATUS_COMPLETED, STAGE_DONE, warning, report.project_name, report.project_score,
                report.project_label, report.total_packages, report.vulnerable_packages,
                report.critical_issues, json.dumps([asdict(fix) for fix in report.fixes]),
                current_time(), scan_id,
            ),
        )
        connection.executemany(
            """INSERT INTO packages (scan_id, package_key, name, version, is_direct, score, label,
               highest_cvss, highest_epss, vulnerability_count, introduced_via_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    scan_id, risk.key, risk.name, risk.version, int(risk.is_direct), risk.score, risk.label,
                    risk.highest_cvss, risk.highest_epss, risk.vulnerability_count, json.dumps(risk.introduced_via),
                )
                for risk in report.package_risks
            ],
        )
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


def list_scans_for_user(connection: sqlite3.Connection, user_id: int, limit: int, offset: int) -> dict[str, Any]:
    """One page of a user's scan history, newest first, plus how many scans they have in total.

    Only the few fields the history list shows, not the packages and vulnerabilities.
    Example: list_scans_for_user(connection, 1, limit=20, offset=0) -> {"scans": [...], "total": 45}
    """
    total = connection.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (user_id,)).fetchone()[0]
    rows = connection.execute(
        """SELECT id, project_name, source, created_at, status, project_score, project_label, vulnerable_packages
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
    result["packages"] = load_packages(connection, scan_id)
    result["vulnerabilities"] = load_vulnerabilities(connection, scan_id, result["packages"])
    return result


def load_packages(connection: sqlite3.Connection, scan_id: int) -> list[dict[str, Any]]:
    """Every package of a scan, riskiest first."""
    rows = connection.execute(
        "SELECT * FROM packages WHERE scan_id = ? ORDER BY score DESC, name, version", (scan_id,)
    ).fetchall()
    return [
        {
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
        }
        for row in rows
    ]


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
