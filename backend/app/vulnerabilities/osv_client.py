# osv_client.py: the only file that talks to OSV.dev over the internet.
# It asks two questions:
#   1. "Which of these packages have known vulnerabilities?" (one batch request)
#   2. "Give me the full details of vulnerability X." (one request each)
# Timeouts, rate limits (HTTP 429) and server errors are retried, then turned
# into a friendly VulnerabilityLookupError.
import time
from typing import Any

import httpx

from app.config import (
    HTTP_MAX_ATTEMPTS,
    HTTP_MAX_RETRY_WAIT_SECONDS,
    HTTP_RETRY_WAIT_SECONDS,
    OSV_BATCH_SIZE,
    OSV_ECOSYSTEM,
    OSV_QUERY_BATCH_URL,
    OSV_VULN_URL,
    REQUEST_TIMEOUT_SECONDS,
)
from app.vulnerabilities.errors import VulnerabilityLookupError


def send_request_with_retries(http_client: httpx.Client, method: str, url: str, **request_options: Any) -> httpx.Response:
    """Send a request, retrying on timeouts, rate limits and server errors.

    Waits 1s, then 2s, then 4s (capped) between tries, or the server's own
    Retry-After if it sends one. Raises VulnerabilityLookupError when it gives up.
    """
    wait_seconds = HTTP_RETRY_WAIT_SECONDS
    last_problem = ""

    for attempt in range(1, HTTP_MAX_ATTEMPTS + 1):
        retry_after_header = None
        try:
            response = http_client.request(method, url, timeout=REQUEST_TIMEOUT_SECONDS, **request_options)
        except httpx.TimeoutException:
            last_problem = "OSV.dev took too long to answer."
        except httpx.TransportError:
            last_problem = "Could not connect to OSV.dev. Check the internet connection."
        else:
            if response.status_code == 429:
                last_problem = "OSV.dev is rate limiting us. Please wait a minute and scan again."
                retry_after_header = response.headers.get("Retry-After")
            elif response.status_code >= 500:
                last_problem = f"OSV.dev had a server problem (HTTP {response.status_code})."
            elif response.status_code >= 400:
                raise VulnerabilityLookupError(f"OSV.dev rejected the request (HTTP {response.status_code}).")
            else:
                return response

        if attempt < HTTP_MAX_ATTEMPTS:
            time.sleep(choose_wait_seconds(wait_seconds, retry_after_header))
            wait_seconds *= 2

    raise VulnerabilityLookupError(last_problem)


def choose_wait_seconds(default_wait: float, retry_after_header: str | None) -> float:
    """Use the server's Retry-After (if it is a number), but never wait too long.

    Example: choose_wait_seconds(1.0, "3") -> 3.0; choose_wait_seconds(1.0, "999") -> 10.0
    """
    if retry_after_header is not None and retry_after_header.isdigit():
        return min(float(retry_after_header), HTTP_MAX_RETRY_WAIT_SECONDS)
    return min(default_wait, HTTP_MAX_RETRY_WAIT_SECONDS)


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
        response = send_request_with_retries(http_client, "POST", OSV_QUERY_BATCH_URL, json=body)
        results = parse_json_or_fail(response).get("results", [])
        if len(results) != len(chunk):
            raise VulnerabilityLookupError("OSV.dev returned an unexpected answer. Please try again.")
        for result in results:
            ids_per_package.append([vuln["id"] for vuln in result.get("vulns", [])])
    return ids_per_package


def fetch_vulnerability_record(http_client: httpx.Client, vulnerability_id: str) -> dict[str, Any]:
    """Download the full OSV record (summary, details, severity, fixed versions).

    Example: fetch_vulnerability_record(client, "GHSA-35jh-r3h4-6jhm") -> {"id": ..., "details": ...}
    """
    response = send_request_with_retries(http_client, "GET", OSV_VULN_URL.format(vuln_id=vulnerability_id))
    return parse_json_or_fail(response)


def parse_json_or_fail(response: httpx.Response) -> dict[str, Any]:
    """Read the JSON body, or raise a friendly error if OSV sent something else."""
    try:
        body = response.json()
    except ValueError as error:
        raise VulnerabilityLookupError("OSV.dev returned an unexpected answer. Please try again.") from error
    if not isinstance(body, dict):
        raise VulnerabilityLookupError("OSV.dev returned an unexpected answer. Please try again.")
    return body
