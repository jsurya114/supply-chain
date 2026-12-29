# database.py: SQLite connection and table creation.
# SQL is kept simple and standard so moving to PostgreSQL later is easy.
# Every thread (request or background scan) opens its OWN connection.
import logging
import os
import sqlite3
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Iterator

from app import config

logger = logging.getLogger(__name__)

SQLITE_PREFIX = "sqlite:///"

# Only the password HASH is stored, never the password. Emails are saved in lowercase.
CREATE_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Membership cards. We store only a HASH of each card's secret, never the secret itself.
-- family_id groups every card issued from one login, so a stolen-and-reused card can cancel the whole chain.
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    family_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    rotated_at TEXT   -- set only when the card was swapped for a new one (not on logout or theft)
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id),
    source TEXT NOT NULL,
    project_name TEXT,
    status TEXT NOT NULL,
    stage TEXT,
    error_message TEXT,
    warning TEXT,
    project_score INTEGER,
    project_label TEXT,
    total_packages INTEGER,
    vulnerable_packages INTEGER,
    critical_issues INTEGER,
    fixes_json TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    package_key TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    is_direct INTEGER NOT NULL,
    score INTEGER NOT NULL,
    label TEXT NOT NULL,
    highest_cvss REAL,
    highest_epss REAL,
    vulnerability_count INTEGER NOT NULL,
    introduced_via_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    package_key TEXT NOT NULL,
    vulnerability_id TEXT NOT NULL,
    aliases_json TEXT NOT NULL,
    summary TEXT,
    description TEXT,
    cvss_score REAL,
    cvss_vector TEXT,
    cvss_is_estimated INTEGER NOT NULL,
    severity_label TEXT NOT NULL,
    epss_score REAL,
    fixed_version TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires ON refresh_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_packages_scan_id ON packages(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
"""


def database_file_path() -> str:
    """Work out the SQLite file path from DATABASE_URL.

    Example: "sqlite:///./supply_chain.db" -> "./supply_chain.db"
    """
    if not config.DATABASE_URL.startswith(SQLITE_PREFIX):
        raise RuntimeError("Only sqlite:/// database URLs are supported for now.")
    return config.DATABASE_URL.removeprefix(SQLITE_PREFIX)


def connect() -> sqlite3.Connection:
    """Open a new connection. Rows can be read like dicts (row["name"]).

    The caller must close it. check_same_thread=False only because the web
    framework may open and close a connection on different worker threads;
    a connection is still used by one request at a time.
    """
    connection = sqlite3.connect(database_file_path(), check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")  # so deleting a scan deletes its rows
    return connection


def column_names(connection: sqlite3.Connection, table: str) -> set[str]:
    """The columns a table has now. Example: column_names(connection, "scans") -> {"id", "status", ...}"""
    return {row["name"] for row in connection.execute(f"PRAGMA table_info({table})")}


# ---------- upgrading an older database ----------
# "CREATE TABLE IF NOT EXISTS" never changes a table that is already there, so everything added after the first version
# is a numbered MIGRATION. Rules: additive only (new columns and tables, never rename or delete), and each one checks
# what already exists, so running it twice is harmless. SQLite's built-in PRAGMA user_version remembers the last number
# done. A database from before migrations existed has user_version 0 and simply runs them all.

def add_refresh_token_rotated_at(connection: sqlite3.Connection) -> None:
    if "rotated_at" not in column_names(connection, "refresh_tokens"):
        connection.execute("ALTER TABLE refresh_tokens ADD COLUMN rotated_at TEXT")


def add_supply_chain_storage(connection: sqlite3.Connection) -> None:
    """Phase 2, Step 8: where the warning flags, malware findings and "incomplete" notes of each package are kept.

    Old scans keep these columns EMPTY (NULL), which means "the signal checks were not run", never "nothing found".
    """
    if "signals_version" not in column_names(connection, "scans"):
        connection.execute("ALTER TABLE scans ADD COLUMN signals_version INTEGER")  # NULL = an old scan
    existing = column_names(connection, "packages")
    for column, definition in (
        ("incomplete", "INTEGER"),
        ("incomplete_reasons_json", "TEXT"),
        ("score_parts_json", "TEXT"),
        ("malware_checked", "INTEGER"),
        ("registry_status", "TEXT"),
    ):
        if column not in existing:
            connection.execute(f"ALTER TABLE packages ADD COLUMN {column} {definition}")
    connection.executescript(PHASE_2_TABLES_SQL)


PHASE_2_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS signal_flags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    package_key TEXT NOT NULL,
    signal_id TEXT NOT NULL,
    category TEXT NOT NULL,
    points REAL NOT NULL,
    reason TEXT NOT NULL      -- untrusted text (it can quote a package's own script): show it as plain text only
);

CREATE TABLE IF NOT EXISTS malware_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    package_key TEXT NOT NULL,
    ids_json TEXT NOT NULL,
    summary TEXT,
    urls_json TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_signal_flags_scan_id ON signal_flags(scan_id);
CREATE INDEX IF NOT EXISTS idx_malware_findings_scan_id ON malware_findings(scan_id);
"""

def add_login_attempts(connection: sqlite3.Connection) -> None:
    """Phase 2, Step 8: failed logins, kept in the database so the limit survives a restart (and works with several workers).
    Only a keyed hash of the email or address is stored, never the email itself (an unknown email is counted too)."""
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,            -- "email" or "ip"
            key_hash TEXT NOT NULL,
            attempted_at TEXT NOT NULL     -- UTC, ISO format, one row per FAILED login
        );
        CREATE INDEX IF NOT EXISTS idx_login_attempts_lookup ON login_attempts(kind, key_hash, attempted_at);
        """
    )


MIGRATIONS: list[tuple[int, Callable[[sqlite3.Connection], None]]] = [
    (1, add_refresh_token_rotated_at),
    (2, add_supply_chain_storage),
    (3, add_login_attempts),
]


def schema_version(connection: sqlite3.Connection) -> int:
    return connection.execute("PRAGMA user_version").fetchone()[0]


def back_up_database_file(connection: sqlite3.Connection) -> Path | None:
    """Before upgrading a database that already holds data, save a copy next to it:
    supply_chain.db -> supply_chain-backup-20261229-221500.db (ends in .db, so git ignores it like the original).
    Old backups are never deleted by the app: delete them yourself once the upgrade is confirmed good.

    Uses SQLite's own backup, which gives a consistent copy. If the copy cannot be made we STOP: your scans are
    worth more than an upgrade. Returns the path, or None for a database with no file.
    """
    source = Path(database_file_path())
    if not source.exists():
        return None
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    number = 1
    while True:
        suffix = "" if number == 1 else f"-{number}"
        target = source.with_name(f"{source.stem}-backup-{stamp}{suffix}{source.suffix}")
        try:
            # The copy holds password and token hashes, so it is created for the owner only (0600) and never replaces a file.
            os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            break
        except FileExistsError:
            number += 1
    copy = sqlite3.connect(target)
    try:
        connection.backup(copy)
    finally:
        copy.close()
    logger.info("Backed up the database to %s before upgrading it.", target)
    return target


def upgrade_database(connection: sqlite3.Connection) -> None:
    """Run every migration newer than the database's version, each one all-or-nothing."""
    pending = [(number, migration) for number, migration in MIGRATIONS if number > schema_version(connection)]
    for number, migration in pending:
        connection.execute("BEGIN")
        try:
            migration(connection)
            connection.execute(f"PRAGMA user_version = {number}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise


def create_tables() -> None:
    """Create the tables if they do not exist yet, and upgrade an older database. Safe to run on every start."""
    connection = connect()
    try:
        tables = {row["name"] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        has_data = "scans" in tables or "users" in tables  # a database made by an older version of the app
        if has_data and schema_version(connection) < MIGRATIONS[-1][0]:
            back_up_database_file(connection)
        connection.executescript(CREATE_TABLES_SQL)
        upgrade_database(connection)
        connection.commit()
    finally:
        connection.close()


def get_db() -> Iterator[sqlite3.Connection]:
    """FastAPI dependency: give each request its own connection and close it afterwards."""
    connection = connect()
    try:
        yield connection
    finally:
        connection.close()
