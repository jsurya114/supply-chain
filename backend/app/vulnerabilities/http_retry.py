# http_retry.py: shared "ask politely, retry if busy" logic for every public API we
# call (OSV.dev, FIRST.org EPSS). Timeouts, rate limits (HTTP 429) and server
# errors are retried, then turned into a friendly VulnerabilityLookupError.
import time
from typing import Any

import httpx

from app.config import (
    HTTP_MAX_ATTEMPTS,
    HTTP_MAX_RETRY_WAIT_SECONDS,
    HTTP_RETRY_WAIT_SECONDS,
    REQUEST_TIMEOUT_SECONDS,
)
from app.vulnerabilities.errors import VulnerabilityLookupError


def send_request_with_retries(
    http_client: httpx.Client, service_name: str, method: str, url: str, **request_options: Any
) -> httpx.Response:
    """Send a request, retrying on timeouts, rate limits and server errors.

    Waits 1s, then 2s (capped), or the server's own Retry-After if it sends one.
    `service_name` (e.g. "OSV.dev") is only used to write clear error messages.
    Raises VulnerabilityLookupError when it gives up.
    """
    wait_seconds = HTTP_RETRY_WAIT_SECONDS
    last_problem = ""

    for attempt in range(1, HTTP_MAX_ATTEMPTS + 1):
        retry_after_header = None
        try:
            response = http_client.request(method, url, timeout=REQUEST_TIMEOUT_SECONDS, **request_options)
        except httpx.TimeoutException:
            last_problem = f"{service_name} took too long to answer."
        except httpx.TransportError:
            last_problem = f"Could not connect to {service_name}. Check the internet connection."
        else:
            if response.status_code == 429:
                last_problem = f"{service_name} is rate limiting us. Please wait a minute and scan again."
                retry_after_header = response.headers.get("Retry-After")
            elif response.status_code >= 500:
                last_problem = f"{service_name} had a server problem (HTTP {response.status_code})."
            elif response.status_code >= 400:
                raise VulnerabilityLookupError(f"{service_name} rejected the request (HTTP {response.status_code}).")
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


def parse_json_or_fail(response: httpx.Response, service_name: str) -> dict[str, Any]:
    """Read the JSON body, or raise a friendly error if the service sent something else."""
    try:
        body = response.json()
    except ValueError as error:
        raise VulnerabilityLookupError(f"{service_name} returned an unexpected answer. Please try again.") from error
    if not isinstance(body, dict):
        raise VulnerabilityLookupError(f"{service_name} returned an unexpected answer. Please try again.")
    return body
