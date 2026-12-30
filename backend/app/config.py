# config.py: the one place for constants, weights, labels and API URLs.
# Why one file: when we tune the scoring weights later we change them here only.
import os

from dotenv import load_dotenv

load_dotenv()  # reads backend/.env so secrets stay out of the code

# --- External data sources ---
OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
EPSS_URL = "https://api.first.org/data/v1/epss"
REQUEST_TIMEOUT_SECONDS = 15

# --- Part 1 scoring weights (the known-vulnerability part: these two add up to 1.0, worth up to 100 points) ---
WEIGHT_CVSS = 0.6
WEIGHT_EPSS = 0.4
# --- Part 2, Step 7: the signal groups are ADDED ON TOP of the Part 1 score, so the weights overall are NOT normalised
# to 1. This keeps every old score exactly the same. Signals alone reach at most 100 x 0.5 = 50 (Medium); the total is
# capped at 100. A confirmed malware report (MAL- id) sets the package score to MALICIOUS_SCORE.
WEIGHT_BEHAVIOUR = 0.20
WEIGHT_TYPOSQUAT = 0.15
WEIGHT_HEALTH = 0.15
SIGNAL_GROUP_WEIGHTS = {"behaviour": WEIGHT_BEHAVIOUR, "typosquat": WEIGHT_TYPOSQUAT, "health": WEIGHT_HEALTH}
MALICIOUS_SCORE = 100
SIGNALS_VERSION = 1   # stored on a scan that ran the Part 2 checks; an old scan has none (NULL), which reads as "not run"

# --- Part 2: supply chain signals (see app/signals/) ---
# Every signal belongs to one group. Phase 2 Step 7 gives each group its own weight in the package score.
SIGNAL_CATEGORIES = ("behaviour", "typosquat", "health")
SIGNAL_MIN_POINTS = 0.0   # a flag's points run from 0 (barely worrying) ...
SIGNAL_MAX_POINTS = 1.0   # ... to 1 (as bad as it gets)
# Thresholds for individual signals (how many days is "very new", and so on) are added here with each signal.

# --- Part 2, Step 4: typosquatting (see app/typosquat/) ---
TYPOSQUAT_MIN_NAME_LENGTH = 5          # shorter names are not compared: too many harmless near-matches (ms, mz, ws ...)
TYPOSQUAT_MAX_EDITS = 1                # one letter added, removed or changed, or two neighbouring letters swapped
TYPOSQUAT_POINTS_SWAPPED = 0.9         # "lodahs": two neighbouring letters swapped; very rarely an accident
TYPOSQUAT_POINTS_ONE_EDIT = 0.8        # "lodsh": one letter added, removed or changed
TYPOSQUAT_POINTS_SEPARATOR = 0.7       # "crossenv": same as "cross-env" apart from - _ . ; sometimes a real, different package
TYPOSQUAT_HIGH_DOWNLOADS = 100_000     # a name this widely used each week is probably a real package: points cut a lot, never to zero
TYPOSQUAT_HIGH_FACTOR = 0.25           # ... by this factor. Download counts can be faked, so the flag is never fully removed.
TYPOSQUAT_REDUCE_DOWNLOADS = 10_000    # between this and the line above, the points are cut ...
TYPOSQUAT_REDUCED_FACTOR = 0.5         # ... by this factor. Unknown downloads change nothing.

# --- Part 2, Step 5: install scripts and package health (see app/signals/install_scripts.py and health.py) ---
# Install scripts: only DANGEROUS patterns raise points. A plain "node-gyp rebuild" or "node install.js" is normal.
SCRIPT_POINTS_REMOTE_CODE = 0.9        # curl/wget piped into a shell, node -e with a web address, powershell that downloads or hides
SCRIPT_POINTS_DOWNLOAD_AND_RUN = 0.8   # downloads a file, then makes it executable or runs it
SCRIPT_POINTS_BASE64_AND_RUN = 0.7     # decodes base64 and runs the result (eval, new Function, a shell)
SCRIPT_POINTS_EVAL = 0.6               # eval( or new Function( on its own
SCRIPT_POINTS_POWERSHELL = 0.6         # powershell on its own (not needed by a package that also works on Mac and Linux)
SCRIPT_POINTS_BASE64 = 0.4             # decodes base64 on its own
SCRIPT_POINTS_MENTIONS_DOWNLOAD = 0.5  # backup rule: the script text mentions a download tool or a web address anywhere (no parsing)
SCRIPT_POINTS_TRUNCATED = 0.3          # the script is longer than we keep, so the rest was not checked
SCRIPT_REASON_MAX_CHARS = 300          # the script line shown in a reason is cut to this length
SCRIPT_REASON_MAX_SCRIPTS = 3          # a reason shows at most this many scripts
# Health: each strong fact is a small flag on its own; weak facts only add a little when a strong one is present.
HEALTH_NEW_PACKAGE_DAYS = 30           # first published less than this many days ago
HEALTH_POINTS_NEW_PACKAGE = 0.30
HEALTH_POINTS_PUBLISHER_CHANGED = 0.35 # the person who published this version differs from the one before
HEALTH_LOW_DOWNLOADS = 50              # fewer weekly downloads than this (for a package older than the line above)
HEALTH_POINTS_LOW_DOWNLOADS = 0.20
HEALTH_ABANDONED_DAYS = 730            # last release more than this many days ago (about 2 years) ...
HEALTH_ABANDONED_MAX_DOWNLOADS = 10_000  # ... and fewer weekly downloads than this: a quiet package nobody looks after
HEALTH_POINTS_ABANDONED = 0.15
HEALTH_POINTS_PER_WEAK_FACT = 0.05     # one maintainer, no repository link, no provenance
# npm user names cannot contain spaces, so nobody can register an account with this name: it is the real CI publisher.
CI_PUBLISHER_NAMES = ("GitHub Actions",)

# --- Part 2, Step 3: known-malicious packages (see app/malicious/) ---
MALICIOUS_ID_PREFIX = "MAL-"           # OSV ids from the OpenSSF malicious-packages reports; only these count as confirmed
OSV_PAGE_URL = "https://osv.dev/vulnerability/{vuln_id}"
MAX_MALWARE_SUMMARY_LENGTH = 300       # the summary comes from outside, so it is cut to this length
MALICIOUS_MESSAGE = (
    "Reported as malicious code, not as a vulnerability. Remove it, and treat any secrets "
    "(tokens, keys, passwords) that were available where it was installed as exposed."
)

# --- Part 2, Step 2: npm registry metadata (see app/npm_registry/) ---
NPM_DOWNLOADS_URL = "https://api.npmjs.org/downloads/point/last-week/"
NPM_DOWNLOADS_BULK_SIZE = 128          # the downloads API takes at most 128 names per request (unscoped names only)
REGISTRY_TIMEOUT_SECONDS = 20          # per request; a full package history can be big
REGISTRY_MAX_WORKERS = 8               # requests in flight at once: polite to the registry, quick for us
DOWNLOADS_MAX_WORKERS = 3              # the downloads API is stricter (it answered 429 to a burst of 8), so fewer at once
REGISTRY_MAX_RESPONSE_BYTES = 10 * 1024 * 1024        # a full package history bigger than this is not downloaded
REGISTRY_VERSION_MAX_RESPONSE_BYTES = 1024 * 1024     # the small one-version document used instead
REGISTRY_TOTAL_BUDGET_SECONDS = 60     # after this long, packages not yet asked about are left as "no data"
REGISTRY_FAILURES_BEFORE_GIVING_UP = 3 # this many failures in a row and we stop asking for this scan
# Stricter than NPM_VERSION_REGEX: this one decides what may go into a web address, so build metadata is limited to safe characters.
REGISTRY_VERSION_REGEX = r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$"
INSTALL_SCRIPT_NAMES = ("preinstall", "install", "postinstall")  # the scripts npm runs by itself when installing
MAX_SCRIPT_TEXT_LENGTH = 10_000        # registry text is untrusted: long strings are cut to these lengths (longer scripts are flagged)
MAX_TEXT_LENGTH = 500
MAX_MAINTAINERS_KEPT = 100

# --- Risk labels: (lowest score, highest score, label) ---
RISK_LABELS = [
    (0, 29, "Low"),
    (30, 59, "Medium"),
    (60, 79, "High"),
    (80, 100, "Critical"),
]

# --- Database ---
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./supply_chain.db")

# --- Authentication (used from Step 6) ---
# The secret that signs login tokens. It comes from the environment, never from code.
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
JWT_ALGORITHM = "HS256"
# --- Gym analogy: the DAY PASS (access token) is short-lived, the MEMBERSHIP CARD (refresh token) lasts longer ---
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))  # env override is handy for testing
REFRESH_TOKEN_EXPIRE_DAYS = 7
# For this many seconds after a card is swapped, the old card is still accepted. It covers two browser
# tabs sending the same card at almost the same moment, which is not theft.
REFRESH_REUSE_GRACE_SECONDS = 10
REFRESH_COOKIE_NAME = "refresh_token"
# The browser sends the cookie ONLY to URLs starting with this path, so it never travels
# with scan requests, only with login / refresh / logout.
REFRESH_COOKIE_PATH = "/api/auth"
# Set COOKIE_SECURE=true when the site runs on https, so the cookie is never sent over plain http.
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
# The exact address of the website allowed to call this API with cookies (CORS).
# Never "*": browsers refuse "*" together with cookies, and it would be unsafe anyway.
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")


def positive_int_from_environment(name: str, default: int) -> int:
    """Read a whole number of 1 or more from an environment variable. A wrong value stops the server at start-up with a
    clear message (a typo should not silently switch a protection off).
    Example: LOGIN_MAX_FAILURES_PER_EMAIL=10 -> 10; unset -> the default; "abc" or "0" -> RuntimeError."""
    text = os.getenv(name, "").strip()
    if not text:
        return default
    try:
        value = int(text)
    except ValueError:
        value = 0
    if value < 1:
        raise RuntimeError(f"{name} must be a whole number of 1 or more (got {text!r}).")
    return value


# Login attempt limiting (app/auth/login_limiter.py). Only FAILED logins count. All three can be changed with environment
# variables, for example to relax them during a demo when a whole lab shares one IP address (see .env.example).
LOGIN_MAX_FAILURES_PER_EMAIL = positive_int_from_environment("LOGIN_MAX_FAILURES_PER_EMAIL", 5)
LOGIN_MAX_FAILURES_PER_IP = positive_int_from_environment("LOGIN_MAX_FAILURES_PER_IP", 20)
LOGIN_WINDOW_MINUTES = positive_int_from_environment("LOGIN_WINDOW_MINUTES", 15)
# Behind a reverse proxy every request seems to come from the proxy, so the real address is in X-Forwarded-For. A client can
# write that header itself, so it is believed ONLY when this is true, and then only the LAST address (the one our own
# proxy added). Leave it false unless exactly one proxy you control sits in front of the app.
LOGIN_TRUST_PROXY_HEADERS = os.getenv("LOGIN_TRUST_PROXY_HEADERS", "false").lower() == "true"
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_BYTES = 72        # bcrypt silently ignores anything past 72 bytes, so we refuse longer ones
BCRYPT_ROUNDS = 12             # how slow hashing is on purpose (higher = harder to brute-force)
MIN_JWT_SECRET_LENGTH = 32     # a short secret can be guessed, so the server refuses to start with one
MAX_NAME_LENGTH = 100
MAX_EMAIL_LENGTH = 254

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

# --- Vulnerability lookup (Step 2) ---
OSV_ECOSYSTEM = "npm"
OSV_BATCH_SIZE = 1000          # OSV accepts at most 1000 packages per batch request
OSV_MAX_PAGES = 10             # OSV splits a very long answer for one package into pages; we follow at most this many
HTTP_MAX_ATTEMPTS = 3          # how many times we try a request before giving up
HTTP_RETRY_WAIT_SECONDS = 1.0  # first wait; doubles each retry
HTTP_MAX_RETRY_WAIT_SECONDS = 10.0
CACHE_TTL_SECONDS = 24 * 60 * 60  # remembered answers expire after one day

# CVSS 0-10 score -> label (lowest score, label), checked from the top down.
CVSS_SEVERITY_BANDS = [(9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low")]
# Some OSV records give only a word like "HIGH", no numeric vector. We turn the
# word into the middle of its CVSS band and mark the score as an estimate.
SEVERITY_WORD_TO_ESTIMATED_SCORE = {"LOW": 2.0, "MODERATE": 5.5, "MEDIUM": 5.5, "HIGH": 8.0, "CRITICAL": 9.5}

# --- EPSS (Step 3) ---
EPSS_BATCH_SIZE = 100  # CVE ids per request; keeps the web address short enough

# --- Risk scoring and fixes (Step 4) ---
# A package scoring at least this is counted as "risky" for the project bonus.
RISKY_PACKAGE_SCORE_THRESHOLD = 30
# The project score is the worst package score plus up to this many extra points,
# scaled by the share of risky packages. Small on purpose: one critical package
# must still decide the result.
PROJECT_RISKY_SHARE_MAX_BONUS = 10

# Fix ordering = package risk score + bonuses for being widely used and near the top.
FIX_BONUS_PER_DEPENDENT = 3        # points for each other package that needs it...
FIX_MAX_DEPENDENTS_COUNTED = 5     # ...counted up to this many
FIX_BONUS_BY_DEPTH = {1: 5, 2: 3, 3: 1}  # depth 1 = a direct dependency

# --- Scan API and ingestion (Step 5) ---
MAX_UPLOAD_BYTES = 10 * 1024 * 1024        # lockfiles for big projects can be a few MB
ALLOWED_UPLOAD_FILENAMES = ["package.json", "package-lock.json"]
GITHUB_CLONE_TIMEOUT_SECONDS = 60
MAX_PROJECT_NAME_LENGTH = 214  # npm's own limit for a package name
# Only plain https://github.com/<owner>/<repo> links are accepted. Nothing else
# (other hosts, ssh, file://, extra paths) so the server cannot be pointed elsewhere.
GITHUB_URL_PATTERN = r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"

# Scan status values stored in the database.
STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"

# --- Scan history ---
HISTORY_DEFAULT_LIMIT = 20     # scans returned per page
HISTORY_MAX_LIMIT = 100        # nobody can ask for more than this at once
HISTORY_MAX_OFFSET = 1_000_000
# A scan still "running" after this long is stuck (for example the server restarted), so it may be deleted.
STUCK_SCAN_MINUTES = 10

# The stages the New Scan page shows as progress, in order.
STAGE_FETCHING_REPOSITORY = "fetching_repository"
STAGE_READING_DEPENDENCIES = "reading_dependencies"
STAGE_CHECKING_VULNERABILITIES = "checking_vulnerabilities"
STAGE_CHECKING_MALWARE = "checking_malware"
STAGE_READING_PACKAGE_FACTS = "reading_package_facts"
STAGE_LOOKING_FOR_WARNING_SIGNS = "looking_for_warning_signs"
STAGE_SCORING = "scoring"
STAGE_DONE = "done"

# --- Text patterns (regular expressions) ---
# npm package name: lowercase letters, digits, - . _ ~ and an optional @scope/ prefix.
PACKAGE_NAME_REGEX = r"^(@[a-z0-9\-~][a-z0-9\-._~]*/)?[a-z0-9\-~][a-z0-9\-._~]*$"
# A registry version, range or tag only: letters, digits and . - + * ^ ~ < > = | and spaces.
# No ":" "/" "@" "#", which rules out git, http, file, link, npm: aliases and GitHub "user/repo".
VERSION_RANGE_REGEX = r"^[A-Za-z0-9.\-+*^~<>=| ]*$"
# A version number such as 4.17.15, 1.0.0-beta.2 or 0 (used to compare versions).
NPM_VERSION_REGEX = r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.\-]+))?(?:\+.*)?$"
EMAIL_REGEX = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
# Folder that holds installed packages inside a lockfile path.
NODE_MODULES_FOLDER = "node_modules/"

# --- Part 2, Step 12: PDF report (see app/pdf_report/) ---
# Row limits keep a huge scan's PDF a sensible size. Past a limit the report says "N more not shown": never silent.
PDF_MAX_VULNERABILITIES = 300
PDF_MAX_ALERTS_PER_GROUP = 100
PDF_MAX_MALWARE = 100
PDF_MAX_FIXES = 50
PDF_MAX_ROUTES = 50
PDF_MAX_DESCRIPTION_CHARACTERS = 240   # a longer description is shortened, and says so
PDF_MAX_FILE_BYTES = 20 * 1024 * 1024  # a report bigger than this is refused rather than sent
PDF_MAX_PAGES = 150                    # a report that would need more pages is refused while it is being laid out
PDF_MAX_CONCURRENT_REPORTS = 3         # reports being made at the same moment; another request is told to try again
PDF_FILE_NAME_MAX_LETTERS = 40         # of the project name, in the download's file name
