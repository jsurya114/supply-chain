# test_database_upgrade.py: Phase 2, Step 8. A database made by Phase 1 must upgrade cleanly and its scans must open.
# The old tables come from tests/sample_data/phase1_schema.sql, which is CREATE_TABLES_SQL copied unchanged from the git
# tag phase1-submission. Nothing here needs the internet.
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config, database, scan_repository
from app.auth.passwords import hash_password
from app.database import MIGRATIONS, connect, create_tables, schema_version
from app.main import app
from app.models import MaliciousFinding, SignalChecks, SignalFlag
from app.scoring.risk_report import build_risk_report
from tests.auth_helpers import sign_in
from tests.test_risk_report import FINDINGS, SAMPLE

PHASE_1_SCHEMA = (Path(__file__).parent / "sample_data" / "phase1_schema.sql").read_text()
LATEST = MIGRATIONS[-1][0]


def make_phase_1_database(path: Path) -> None:
    """A database exactly as Phase 1 left it: its tables, one user (password 's3cret-pass'), one finished scan, no version number."""
    connection = sqlite3.connect(path)
    connection.executescript(PHASE_1_SCHEMA)
    connection.execute(
        "INSERT INTO users (id, name, email, password_hash, created_at) VALUES (1, 'Asha', 'asha@example.com', ?, '2026-12-01T00:00:00+00:00')",
        (hash_password("s3cret-pass"),),
    )
    connection.execute(
        """INSERT INTO scans (id, user_id, source, project_name, status, stage, project_score, project_label, total_packages,
           vulnerable_packages, critical_issues, fixes_json, created_at, completed_at)
           VALUES (1, 1, 'package-lock.json', 'old-app', 'completed', 'done', 57, 'Medium', 2, 1, 0, ?, '2026-12-02T10:00:00+00:00',
           '2026-12-02T10:00:05+00:00')""",
        (json.dumps([{"package_key": "lodash@4.17.15", "action": "Upgrade lodash from 4.17.15 to 4.17.21."}]),),
    )
    connection.execute("INSERT INTO scans (id, user_id, source, status, created_at) VALUES (2, 1, 'broken.json', 'failed', '2026-12-03T10:00:00+00:00')")
    connection.executemany(
        """INSERT INTO packages (scan_id, package_key, name, version, is_direct, score, label, highest_cvss, highest_epss,
           vulnerability_count, introduced_via_json) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("lodash@4.17.15", "lodash", "4.17.15", 1, 57, "Medium", 8.1, 0.20608, 1, '["lodash@4.17.15"]'),
            ("left-pad@1.3.0", "left-pad", "1.3.0", 1, 0, "Low", None, None, 0, '["left-pad@1.3.0"]'),
        ],
    )
    connection.execute(
        """INSERT INTO findings (scan_id, package_key, vulnerability_id, aliases_json, summary, description, cvss_score, cvss_vector,
           cvss_is_estimated, severity_label, epss_score, fixed_version)
           VALUES (1, 'lodash@4.17.15', 'GHSA-r5fr-rjxr-66jc', '["CVE-2025-1"]', 'Prototype pollution', 'text', 8.1, NULL, 0, 'High', 0.20608, '4.17.21')"""
    )
    connection.commit()
    connection.close()


@pytest.fixture
def phase_1_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "old"
    folder.mkdir()  # tmp_path also holds the shared test database
    path = folder / "supply_chain.db"
    make_phase_1_database(path)
    monkeypatch.setattr(config, "DATABASE_URL", f"sqlite:///{path}")
    return path


def backups_next_to(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.stem}-backup-*{path.suffix}"))


def table_shapes(path: Path) -> dict[str, list[tuple]]:
    connection = sqlite3.connect(path)
    shapes = {
        table: [(row[1], row[2], row[3], row[5]) for row in connection.execute(f"PRAGMA table_info({table})")]
        for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
    }
    connection.close()
    return shapes


# ---------- a Phase 1 database upgrades and its scans still open ----------

def test_a_phase_1_database_upgrades_to_the_latest_version_and_keeps_every_row(phase_1_database: Path) -> None:
    create_tables()

    connection = connect()
    assert schema_version(connection) == LATEST
    assert connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
    assert connection.execute("SELECT COUNT(*) FROM packages").fetchone()[0] == 2
    assert connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    assert connection.execute("SELECT signals_version FROM scans WHERE id = 1").fetchone()[0] is None  # an old scan stays "not run"
    connection.close()


def test_old_scans_open_through_get_scan_with_signals_checked_false_and_flags_null(phase_1_database: Path) -> None:
    with TestClient(app) as client:  # start-up runs the upgrade
        token = sign_in(client).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        scan = client.get("/api/scan/1", headers=headers)
        assert scan.status_code == 200
        body = scan.json()

        # the Phase 1 content is exactly what was saved
        assert (body["status"], body["project_name"]) == ("completed", "old-app")
        assert body["summary"]["project_score"] == 57 and body["summary"]["project_label"] == "Medium"
        assert body["fixes"][0]["action"] == "Upgrade lodash from 4.17.15 to 4.17.21."
        assert [item["id"] for item in body["vulnerabilities"]] == ["GHSA-r5fr-rjxr-66jc"]
        assert [package["key"] for package in body["packages"]] == ["lodash@4.17.15", "left-pad@1.3.0"]

        # the Part 2 side says "not run": null, never an empty list or a zero
        assert body["summary"]["signals_checked"] is False
        for field in ("malware_packages", "incomplete_packages", "unchecked_count", "skipped_for_time_count", "unavailable_count", "partial_count"):
            assert body["summary"][field] is None, field
        for package in body["packages"]:
            for field in ("flags", "malicious", "incomplete", "incomplete_reasons", "score_parts", "malware_checked", "registry_status"):
                assert package[field] is None, (package["key"], field)

        failed = client.get("/api/scan/2", headers=headers).json()  # an old failed scan opens too
        assert failed["status"] == "failed" and failed["summary"] is None


def test_old_scans_open_through_the_history_list_with_signals_checked_false(phase_1_database: Path) -> None:
    with TestClient(app) as client:
        token = sign_in(client).json()["access_token"]
        listing = client.get("/api/scans", headers={"Authorization": f"Bearer {token}"}).json()

    assert listing["total"] == 2
    assert [(item["id"], item["status"]) for item in listing["scans"]] == [(2, "failed"), (1, "completed")]
    assert all(item["signals_checked"] is False and item["malware_packages"] is None for item in listing["scans"])
    assert all(item["incomplete_packages"] is None for item in listing["scans"])  # "not checked" is unknown for an old scan, never 0
    assert listing["scans"][1]["project_score"] == 57 and listing["scans"][1]["vulnerable_packages"] == 1


def test_a_phase_1_database_is_backed_up_first_and_the_copy_has_all_the_old_rows(phase_1_database: Path) -> None:
    create_tables()

    [backup] = backups_next_to(phase_1_database)
    copy = sqlite3.connect(backup)
    assert copy.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
    assert copy.execute("SELECT COUNT(*) FROM packages").fetchone()[0] == 2
    assert copy.execute("PRAGMA user_version").fetchone()[0] == 0  # the copy is the database BEFORE the upgrade
    assert "signals_version" not in [row[1] for row in copy.execute("PRAGMA table_info(scans)")]
    copy.close()
    assert backup.name.endswith(".db")  # so .gitignore's *.db covers it like the original


def test_the_backup_is_readable_by_its_owner_only_because_it_holds_password_hashes(phase_1_database: Path) -> None:
    create_tables()

    [backup] = backups_next_to(phase_1_database)
    assert backup.stat().st_mode & 0o777 == 0o600


def test_two_backups_in_the_same_second_do_not_overwrite_each_other(phase_1_database: Path) -> None:
    connection = connect()
    first = database.back_up_database_file(connection)
    second = database.back_up_database_file(connection)
    connection.close()

    assert first != second and first.exists() and second.exists()
    assert second.stat().st_mode & 0o777 == 0o600


def test_upgrading_twice_changes_nothing_and_makes_no_second_backup(phase_1_database: Path) -> None:
    create_tables()
    before = table_shapes(phase_1_database)

    create_tables()
    create_tables()

    assert table_shapes(phase_1_database) == before
    assert len(backups_next_to(phase_1_database)) == 1


def test_an_upgraded_database_has_exactly_the_tables_and_columns_of_a_new_one(phase_1_database: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    create_tables()
    fresh = tmp_path / "fresh" / "fresh.db"
    fresh.parent.mkdir()
    monkeypatch.setattr(config, "DATABASE_URL", f"sqlite:///{fresh}")
    create_tables()

    assert table_shapes(phase_1_database) == table_shapes(fresh)


def test_a_brand_new_database_is_not_backed_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "new"
    folder.mkdir()
    path = folder / "supply_chain.db"
    monkeypatch.setattr(config, "DATABASE_URL", f"sqlite:///{path}")

    create_tables()

    assert schema_version(connect()) == LATEST and backups_next_to(path) == []


def test_a_database_with_a_forgotten_version_number_but_some_new_columns_still_upgrades(phase_1_database: Path) -> None:
    connection = sqlite3.connect(phase_1_database)
    connection.execute("ALTER TABLE scans ADD COLUMN signals_version INTEGER")  # an interrupted earlier upgrade left this behind
    connection.commit()
    connection.close()

    create_tables()

    assert schema_version(connect()) == LATEST


# ---------- safety ----------

def test_if_the_backup_cannot_be_made_nothing_is_upgraded(phase_1_database: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def disk_full(connection):
        raise OSError("disk full")

    monkeypatch.setattr(database, "back_up_database_file", disk_full)

    with pytest.raises(OSError):
        create_tables()

    connection = sqlite3.connect(phase_1_database)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    assert "signals_version" not in [row[1] for row in connection.execute("PRAGMA table_info(scans)")]
    connection.close()


def test_a_migration_that_fails_halfway_is_rolled_back(phase_1_database: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def half_done(connection: sqlite3.Connection) -> None:
        connection.execute("ALTER TABLE scans ADD COLUMN half_done TEXT")
        raise RuntimeError("boom")

    monkeypatch.setattr(database, "MIGRATIONS", [*MIGRATIONS[:1], (2, half_done)])

    with pytest.raises(RuntimeError):
        create_tables()

    connection = sqlite3.connect(phase_1_database)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 1  # step 1 was kept, step 2 was undone
    assert "half_done" not in [row[1] for row in connection.execute("PRAGMA table_info(scans)")]
    connection.close()


# ---------- saving and loading a Part 2 scan ----------

def a_malware_finding() -> MaliciousFinding:
    return MaliciousFinding(
        "express", "4.17.1", ("MAL-2025-20690",), "Malicious code in express (npm)",
        ("https://osv.dev/vulnerability/MAL-2025-20690",), "OSV lists this version as a known malicious package.",
    )


def a_part_2_report():
    flag = SignalFlag("health_publisher_changed", 0.35, 'Published by "x"; the previous version was published by "y". <b>text</b>')
    return build_risk_report(
        SAMPLE, FINDINGS,
        flags_by_key={"ms@2.0.0": [flag]},
        malicious_by_key={"express@4.17.1": a_malware_finding()},
        checks_by_key={
            "express@4.17.1": SignalChecks(),
            "ms@2.0.0": SignalChecks(malware_checked=False, registry="skipped"),
            "debug@2.6.9": SignalChecks(registry="partial"),
            "lodash@4.17.15": SignalChecks(registry="unavailable"),
        },
    )


def test_a_part_2_scan_round_trips_flags_malware_and_incomplete_notes() -> None:
    connection = connect()
    scan_id = scan_repository.create_scan(connection, "package-lock.json")
    report = a_part_2_report()
    scan_repository.save_completed_scan(connection, scan_id, report, FINDINGS, signals_checked=True)

    scan = scan_repository.get_scan(connection, scan_id)
    connection.close()

    packages = {package["key"]: package for package in scan["packages"]}
    express = packages["express@4.17.1"]
    assert express["score"] == 100 and express["malicious"]["ids"] == ["MAL-2025-20690"]
    assert express["malicious"]["urls"] == ["https://osv.dev/vulnerability/MAL-2025-20690"] and express["incomplete"] is False
    assert express["score_parts"][-1]["label"] == "Confirmed malware report"

    ms = packages["ms@2.0.0"]
    assert [(flag["signal_id"], flag["category"], flag["points"]) for flag in ms["flags"]] == [("health_publisher_changed", "health", 0.35)]
    assert "<b>text</b>" in ms["flags"][0]["reason"]  # kept as plain text, exactly as given
    assert ms["incomplete"] is True and ms["malware_checked"] is False and ms["registry_status"] == "skipped"
    assert "malware check could not be done" in ms["incomplete_reasons"][0]

    assert packages["lodash@4.17.15"]["registry_status"] == "unavailable" and packages["debug@2.6.9"]["registry_status"] == "partial"

    summary = scan["summary"]
    assert summary["signals_checked"] is True and summary["malware_packages"] == 1
    # 9 packages: express is complete; ms was skipped (malware unchecked too), debug is partial, lodash is unavailable, and the
    # other 5 have no check record at all, which is saved fail-closed as "malware unchecked, registry unavailable".
    assert (summary["unchecked_count"], summary["skipped_for_time_count"], summary["unavailable_count"], summary["partial_count"]) == (6, 1, 6, 1)
    assert summary["incomplete_packages"] == 8


def test_in_a_part_2_scan_a_package_with_no_check_record_is_saved_as_incomplete_never_complete() -> None:
    connection = connect()
    scan_id = scan_repository.create_scan(connection, "package-lock.json")
    report = build_risk_report(SAMPLE, FINDINGS, flags_by_key={}, malicious_by_key={}, checks_by_key={})  # no records at all
    scan_repository.save_completed_scan(connection, scan_id, report, FINDINGS, signals_checked=True)

    scan = scan_repository.get_scan(connection, scan_id)
    connection.close()

    assert all(package["incomplete"] is True and package["malware_checked"] is False for package in scan["packages"])
    assert scan["summary"]["incomplete_packages"] == len(scan["packages"])


def test_the_history_list_shows_the_malware_count_of_a_part_2_scan() -> None:
    connection = connect()
    connection.execute("INSERT INTO users (id, name, email, password_hash, created_at) VALUES (1, 'A', 'a@example.com', 'x', 'now')")
    scan_id = scan_repository.create_scan(connection, "package-lock.json", user_id=1)
    scan_repository.save_completed_scan(connection, scan_id, a_part_2_report(), FINDINGS, signals_checked=True)

    [item] = scan_repository.list_scans_for_user(connection, 1, 20, 0)["scans"]
    connection.close()

    assert item["signals_checked"] is True and item["malware_packages"] == 1
    assert item["incomplete_packages"] == 8  # the 8 packages saved without a check record count as not fully checked


def test_deleting_a_scan_deletes_its_flags_and_malware_findings() -> None:
    connection = connect()
    connection.execute("INSERT INTO users (id, name, email, password_hash, created_at) VALUES (1, 'A', 'a@example.com', 'x', 'now')")
    scan_id = scan_repository.create_scan(connection, "package-lock.json", user_id=1)
    scan_repository.save_completed_scan(connection, scan_id, a_part_2_report(), FINDINGS, signals_checked=True)
    assert connection.execute("SELECT COUNT(*) FROM signal_flags").fetchone()[0] == 1
    assert connection.execute("SELECT COUNT(*) FROM malware_findings").fetchone()[0] == 1

    assert scan_repository.delete_scan_owned_by(connection, scan_id, 1) == "deleted"

    assert connection.execute("SELECT COUNT(*) FROM signal_flags").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM malware_findings").fetchone()[0] == 0
    connection.close()


def test_a_failure_while_saving_the_part_2_rows_leaves_nothing_half_saved(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = connect()
    scan_id = scan_repository.create_scan(connection, "package-lock.json")

    def boom(*arguments, **keywords):
        raise sqlite3.OperationalError("disk problem")

    monkeypatch.setattr(scan_repository, "save_signal_results", boom)
    with pytest.raises(sqlite3.OperationalError):
        scan_repository.save_completed_scan(connection, scan_id, a_part_2_report(), FINDINGS, signals_checked=True)

    assert connection.execute("SELECT COUNT(*) FROM packages").fetchone()[0] == 0
    assert connection.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()[0] == "queued"
    connection.close()
