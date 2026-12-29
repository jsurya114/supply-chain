# malicious_ids.py: one tiny rule used by the malware check (app/malicious/):
# an OSV id that starts with "MAL-" is a malware report, not a vulnerability.
# (The vulnerability list still shows these reports for now; hiding them comes back in Step 8, with the wiring.)
# Only this id counts as confirmed. We never guess from the words in an advisory.
import re

from app import config

_MALICIOUS_ID_PATTERN = re.compile(r"^" + re.escape(config.MALICIOUS_ID_PREFIX) + r"[0-9A-Za-z\-]+$")


def is_malicious_id(vulnerability_id: object) -> bool:
    """Example: "MAL-2025-20690" -> True; "GHSA-mh6f-8j2x-4483" -> False; "mal-1" -> False; None -> False."""
    return isinstance(vulnerability_id, str) and _MALICIOUS_ID_PATTERN.fullmatch(vulnerability_id) is not None
