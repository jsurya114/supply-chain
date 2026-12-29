-- phase1_schema.sql: the table definitions of the Phase 1 release, copied unchanged from CREATE_TABLES_SQL in
-- backend/app/database.py at the git tag phase1-submission (commit 5362f79). Used only by tests, to prove that a database
-- made by Phase 1 upgrades cleanly. Do not edit it: it is a record of what real users' databases look like.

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
