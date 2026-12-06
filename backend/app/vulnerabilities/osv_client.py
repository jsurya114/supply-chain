# osv_client.py: the only file that talks to OSV.dev over the internet.
# It asks two questions:
#   1. "Which of these packages have known vulnerabilities?" (one batch request)
#   2. "Give me the full details of vulnerability X." (one request each)
# Retrying and friendly errors are handled by http_retry.py.
from typing import Any

import httpx

from app.config import OSV_BATCH_SIZE, OSV_ECOSYSTEM, OSV_QUERY_BATCH_URL, OSV_VULN_URL
from app.vulnerabilities.errors import VulnerabilityLookupError
from app.vulnerabilities.http_retry import parse_json_or_fail, send_request_with_retries

SERVICE_NAME = "OSV.dev"


def query_vulnerability_ids(http_client: httpx.Client, packages: list[tuple[str, str]]) -> list[list[str]]:
    """Ask OSV which vulnerabilities affect each (name, version).

    Takes: [("lodash", "4.17.15"), ("express", "4.17.1")]
    Returns: one list of vulnerability ids per package, in the same order,
             e.g. [["GHSA-35jh-r3h4-6jhm", ...], []]
    Sends at most OSV_BATCH_SIZE packages per request.
    """
    ids_per_package: list[list[str]] = []
    for start in range(0, len(packages), OSV_BATCH_SIZE):
        chunk = packages[start : start + OSV_BATCH_SIZE]
        body = {
            "queries": [
                {"package": {"name": name, "ecosystem": OSV_ECOSYSTEM}, "version": version} for name, version in chunk
            ]
        }
        response = send_request_with_retries(http_client, SERVICE_NAME, "POST", OSV_QUERY_BATCH_URL, json=body)
        results = parse_json_or_fail(response, SERVICE_NAME).get("results", [])
        if len(results) != len(chunk):
            raise VulnerabilityLookupError("OSV.dev returned an unexpected answer. Please try again.")
        for result in results:
            ids_per_package.append([vuln["id"] for vuln in result.get("vulns", [])])
    return ids_per_package


def fetch_vulnerability_record(http_client: httpx.Client, vulnerability_id: str) -> dict[str, Any]:
    """Download the full OSV record (summary, details, severity, fixed versions).

    Example: fetch_vulnerability_record(client, "GHSA-35jh-r3h4-6jhm") -> {"id": ..., "details": ...}
    """
    response = send_request_with_retries(http_client, SERVICE_NAME, "GET", OSV_VULN_URL.format(vuln_id=vulnerability_id))
    return parse_json_or_fail(response, SERVICE_NAME)
