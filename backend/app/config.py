# config.py: the one place for constants, weights, labels and API URLs.
# Why one file: when we tune the scoring weights later we change them here only.
import os

# --- External data sources ---
OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
EPSS_URL = "https://api.first.org/data/v1/epss"
REQUEST_TIMEOUT_SECONDS = 15

# --- Part 1 scoring weights (must add up to 1.0) ---
# Part 2 will switch to the five-signal weights from the brief.
WEIGHT_CVSS = 0.6
WEIGHT_EPSS = 0.4

# --- Risk labels: (lowest score, highest score, label) ---
RISK_LABELS = [
    (0, 29, "Low"),
    (30, 59, "Medium"),
    (60, 79, "High"),
    (80, 100, "Critical"),
]

# --- Database ---
DATABASE_URL = "sqlite:///./supply_chain.db"

# --- Authentication (used from Step 6) ---
# The secret that signs login tokens. It comes from the environment, never from code.
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60
MIN_PASSWORD_LENGTH = 8

# --- Dependency parsing (Step 1) ---
# The tree's top node: the scanned project itself.
ROOT_NODE_NAME = "(project)"
# package.json / lockfile sections that list dependencies.
# The project's own list includes devDependencies; for installed packages npm only
# installs runtime, optional and peer dependencies.
ROOT_DEPENDENCY_FIELDS = ["dependencies", "devDependencies", "optionalDependencies"]
PACKAGE_DEPENDENCY_FIELDS = ["dependencies", "optionalDependencies", "peerDependencies"]
# How long we let npm run before giving up (seconds).
NPM_TIMEOUT_SECONDS = 120

# --- npm safety (Step 1 hardening) ---
# We only ever let npm talk to the official registry.
NPM_REGISTRY_URL = "https://registry.npmjs.org/"
# The only package.json sections we hand to npm. Everything else (overrides,
# workspaces, scripts, ...) is dropped, because it can point npm at other places.
NPM_ALLOWED_DEPENDENCY_FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
