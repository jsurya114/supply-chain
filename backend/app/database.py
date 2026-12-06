# database.py: SQLite connection and table creation.
# SQL is kept simple and standard so moving to PostgreSQL later is easy.
# Every thread (request or background scan) opens its OWN connection.
import sqlite3

from app import config

SQLITE_PREFIX = "sqlite:///"

# user_id is nullable on purpose: Step 6 adds the users table and fills it in.
CREATE_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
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


def create_tables() -> None:
    """Create the tables if they do not exist yet. Safe to run on every start."""
    connection = connect()
    try:
        connection.executescript(CREATE_TABLES_SQL)
        connection.commit()
    finally:
        connection.close()
