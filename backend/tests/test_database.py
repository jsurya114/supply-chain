# test_database.py: tables exist, user_id is optional, and deleting a scan deletes its rows.
import sqlite3

import pytest

from app.database import connect, create_tables


def test_all_three_tables_are_created() -> None:
    connection = connect()
    names = {row["name"] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    connection.close()
    assert {"scans", "packages", "findings"} <= names


def test_creating_tables_twice_is_safe() -> None:
    create_tables()
    create_tables()


def test_scan_can_be_saved_without_a_user() -> None:
    connection = connect()
    connection.execute("INSERT INTO scans (source, status, created_at) VALUES ('x', 'queued', 'now')")
    row = connection.execute("SELECT user_id FROM scans").fetchone()
    connection.close()
    assert row["user_id"] is None


def test_deleting_a_scan_deletes_its_packages() -> None:
    connection = connect()
    connection.execute("INSERT INTO scans (id, source, status, created_at) VALUES (1, 'x', 'queued', 'now')")
    connection.execute(
        "INSERT INTO packages (scan_id, package_key, name, version, is_direct, score, label, vulnerability_count, introduced_via_json)"
        " VALUES (1, 'a@1', 'a', '1', 1, 0, 'Low', 0, '[]')"
    )
    connection.execute("DELETE FROM scans WHERE id = 1")
    assert connection.execute("SELECT COUNT(*) AS n FROM packages").fetchone()["n"] == 0
    connection.close()


def test_a_package_for_a_missing_scan_is_rejected() -> None:
    connection = connect()
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "INSERT INTO packages (scan_id, package_key, name, version, is_direct, score, label, vulnerability_count, introduced_via_json)"
            " VALUES (999, 'a@1', 'a', '1', 1, 0, 'Low', 0, '[]')"
        )
    connection.close()


def test_an_older_database_gets_the_new_refresh_token_column() -> None:
    connection = connect()
    connection.execute("DROP TABLE IF EXISTS refresh_tokens")
    connection.execute("CREATE TABLE refresh_tokens (id INTEGER PRIMARY KEY, family_id TEXT, expires_at TEXT)")
    connection.execute("PRAGMA user_version = 0")  # a database from before numbered upgrades existed
    connection.commit()
    connection.close()

    create_tables()
    create_tables()  # running it again must be harmless

    connection = connect()
    columns = [row["name"] for row in connection.execute("PRAGMA table_info(refresh_tokens)")]
    connection.close()
    assert columns.count("rotated_at") == 1
