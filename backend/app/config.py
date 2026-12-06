# config.py: the one place for constants, weights, labels and API URLs.
# Why one file: when we tune the scoring weights later we change them here only.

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
