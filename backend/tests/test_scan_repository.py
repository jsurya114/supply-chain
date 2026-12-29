# test_scan_repository.py: saving and loading scans (real SQLite, temporary file).
import pytest

from app import scan_repository
from app.database import connect
from app.parsing.package_lock_parser import parse_package_lock
from app.scoring.risk_report import build_risk_report
from tests.scoring_helpers import SAMPLE_FINDINGS, SAMPLE_LOCKFILE_TEXT

REPORT = build_risk_report(parse_package_lock(SAMPLE_LOCKFILE_TEXT), SAMPLE_FINDINGS)


def test_a_new_scan_is_queued_with_no_user() -> None:
    connection = connect()
    scan_id = scan_repository.create_scan(connection, "package-lock.json")
    scan = scan_repository.get_scan(connection, scan_id)
    connection.close()
    assert (scan["status"], scan["source"], scan["summary"]) == ("queued", "package-lock.json", None)
    assert scan["packages"] == [] and scan["vulnerabilities"] == [] and scan["fixes"] == []


def test_stage_updates_show_as_running() -> None:
    connection = connect()
    scan_id = scan_repository.create_scan(connection, "x")
    scan_repository.update_stage(connection, scan_id, "checking_vulnerabilities")
    scan = scan_repository.get_scan(connection, scan_id)
    connection.close()
    assert (scan["status"], scan["stage"]) == ("running", "checking_vulnerabilities")


def test_failed_scan_keeps_its_message() -> None:
    connection = connect()
    scan_id = scan_repository.create_scan(connection, "x")
    scan_repository.mark_failed(connection, scan_id, "package.json is not valid JSON (line 1).")
    scan = scan_repository.get_scan(connection, scan_id)
    connection.close()
    assert (scan["status"], scan["error_message"]) == ("failed", "package.json is not valid JSON (line 1).")


def test_completed_scan_round_trips_every_field_the_dashboard_needs() -> None:
    connection = connect()
    scan_id = scan_repository.create_scan(connection, "package-lock.json")
    scan_repository.save_completed_scan(connection, scan_id, REPORT, SAMPLE_FINDINGS, warning=None)
    scan = scan_repository.get_scan(connection, scan_id)
    connection.close()

    assert scan["status"] == "completed"
    assert scan["project_name"] == "sample-app"
    assert scan["summary"] == {
        "project_score": 63, "project_label": "High", "total_packages": 9,
        "vulnerable_packages": 2, "critical_issues": 1,
        "signals_checked": False, "malware_packages": None, "incomplete_packages": None, "unchecked_count": None,
        "skipped_for_time_count": None, "unavailable_count": None, "partial_count": None,  # a Part 1 scan: "not run", never 0
    }
    assert len(scan["packages"]) == 9
    assert scan["packages"][0]["key"] == "ms@2.0.0"  # riskiest first

    worst = scan["vulnerabilities"][0]
    assert worst["id"] == "GHSA-example"
    assert (worst["cvss_score"], worst["epss_score"], worst["fixed_version"]) == (9.8, 0.04581, "2.1.3")
    assert worst["is_direct"] is False
    assert worst["introduced_via"] == ["express@4.17.1", "debug@2.6.9", "ms@2.0.0"]
    assert {"summary", "description", "severity_label", "cvss_vector", "cve_ids"} <= worst.keys()

    assert [fix["package_name"] for fix in scan["fixes"]] == ["ms", "lodash"]
    assert len(scan["vulnerabilities"]) == 4


def test_a_failure_while_saving_leaves_nothing_half_saved() -> None:
    broken_findings = {"ms@2.0.0": [SAMPLE_FINDINGS["ms@2.0.0"][0]]}
    broken_findings["ms@2.0.0"][0].aliases = {1, 2}  # a set cannot be saved as JSON -> error mid-save
    connection = connect()
    scan_id = scan_repository.create_scan(connection, "x")
    try:
        with pytest.raises(TypeError):
            scan_repository.save_completed_scan(connection, scan_id, REPORT, broken_findings)
        assert scan_repository.get_scan(connection, scan_id)["status"] == "queued"
        assert connection.execute("SELECT COUNT(*) AS n FROM packages").fetchone()["n"] == 0
    finally:
        broken_findings["ms@2.0.0"][0].aliases = []
        connection.close()


def test_unknown_scan_gives_none() -> None:
    connection = connect()
    assert scan_repository.get_scan(connection, 12345) is None
    connection.close()


def test_a_scan_is_only_returned_to_its_owner() -> None:
    connection = connect()
    for index, email in enumerate(["a@example.com", "b@example.com"], start=1):
        connection.execute(
            "INSERT INTO users (id, name, email, password_hash, created_at) VALUES (?, 'n', ?, 'h', 'now')", (index, email)
        )
    scan_id = scan_repository.create_scan(connection, "package-lock.json", user_id=1)

    assert scan_repository.get_scan_owned_by(connection, scan_id, user_id=1)["id"] == scan_id
    assert scan_repository.get_scan_owned_by(connection, scan_id, user_id=2) is None  # someone else's
    assert scan_repository.get_scan_owned_by(connection, 999, user_id=1) is None      # does not exist
    connection.close()


def test_a_scan_with_no_owner_is_returned_to_nobody() -> None:
    connection = connect()
    connection.execute("INSERT INTO users (id, name, email, password_hash, created_at) VALUES (1, 'n', 'a@example.com', 'h', 'now')")
    scan_id = scan_repository.create_scan(connection, "package-lock.json")  # user_id left empty
    assert scan_repository.get_scan_owned_by(connection, scan_id, user_id=1) is None
    connection.close()
