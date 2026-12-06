# epss_client.py: asks FIRST.org for EPSS scores.
# EPSS = the probability (0 to 1) that a CVE will be exploited in the real world soon.
# Example: Log4Shell CVE-2021-44228 is about 0.99999; lodash CVE-2021-23337 about 0.2.
import httpx

from app.config import EPSS_BATCH_SIZE, EPSS_URL
from app.vulnerabilities.http_retry import parse_json_or_fail, send_request_with_retries

SERVICE_NAME = "EPSS (FIRST.org)"


def fetch_epss_scores(http_client: httpx.Client, cve_ids: list[str]) -> dict[str, float]:
    """Look up EPSS scores for a list of CVE ids.

    Takes: ["CVE-2021-44228", "CVE-2021-23337"]
    Returns: {"CVE-2021-44228": 0.99999, "CVE-2021-23337": 0.20608}
    A CVE that EPSS does not know is simply missing from the result.
    Raises VulnerabilityLookupError (friendly message) if the service fails.
    """
    scores: dict[str, float] = {}
    for start in range(0, len(cve_ids), EPSS_BATCH_SIZE):
        chunk = cve_ids[start : start + EPSS_BATCH_SIZE]
        response = send_request_with_retries(
            http_client, SERVICE_NAME, "GET", EPSS_URL, params={"cve": ",".join(chunk)}
        )
        for item in parse_json_or_fail(response, SERVICE_NAME).get("data", []):
            score = read_score(item)
            if score is not None:
                scores[item["cve"]] = score
    return scores


def read_score(item: dict) -> float | None:
    """Read one EPSS row. EPSS sends numbers as text ("0.206080000").

    Example: {"cve": "CVE-2021-23337", "epss": "0.206080000"} -> 0.20608
    Returns None for a row that is broken or outside 0 to 1.
    """
    try:
        score = float(item["epss"])
    except (KeyError, TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 1.0 else None
