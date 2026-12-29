# registry_requests.py: the only file that makes web requests to the npm registry and downloads API.
# It works like app/vulnerabilities/http_retry.py (timeouts, rate limits and server errors are retried with
# growing waits) with one addition: it refuses to read an answer bigger than a limit.
# Why the limit: a package history can be megabytes, and the answer comes from outside, so we never trust its size.
# We only ever read the answer as JSON text. Nothing from a package is ever run.
import json
import time
from typing import Any

import httpx

from app import config
from app.npm_registry.errors import PackageNotFound, RegistryUnavailable, RequestRejected, ResponseTooLarge
from app.vulnerabilities.http_retry import choose_wait_seconds


def get_json(http_client: httpx.Client, url: str, max_bytes: int) -> Any:
    """GET a web address and return the parsed JSON, or raise one of the errors in errors.py.

    Retries timeouts, HTTP 429 and HTTP 5xx up to config.HTTP_MAX_ATTEMPTS times, waiting 1s, 2s, ...
    (or the server's own Retry-After). Redirects are not followed: the host is fixed in config.py.
    Example: get_json(client, "https://registry.npmjs.org/lodash", 10_000_000) -> {"name": "lodash", ...}
    """
    wait_seconds = config.HTTP_RETRY_WAIT_SECONDS
    last_problem = ""

    for attempt in range(1, config.HTTP_MAX_ATTEMPTS + 1):
        retry_after_header = None
        try:
            with http_client.stream("GET", url, timeout=config.REGISTRY_TIMEOUT_SECONDS) as response:
                status = response.status_code
                if status in (404, 410):
                    raise PackageNotFound(f"No answer exists for {url} (HTTP {status}).")
                if status == 429:
                    last_problem = "The npm registry is rate limiting us."
                    retry_after_header = response.headers.get("Retry-After")
                elif status >= 500:
                    last_problem = f"The npm registry had a server problem (HTTP {status})."
                elif status >= 400:
                    raise RequestRejected(f"The npm registry rejected the request (HTTP {status}).")
                else:
                    return parse_json(read_at_most(response, max_bytes))
        except httpx.TimeoutException:
            last_problem = "The npm registry took too long to answer."
        except httpx.TransportError:
            last_problem = "Could not connect to the npm registry."

        if attempt < config.HTTP_MAX_ATTEMPTS:
            time.sleep(choose_wait_seconds(wait_seconds, retry_after_header))
            wait_seconds *= 2

    raise RegistryUnavailable(last_problem)


def read_at_most(response: httpx.Response, max_bytes: int) -> bytes:
    """Read the body, but give up as soon as it is bigger than `max_bytes`.

    The count is made AFTER decompression, so a small compressed file that unpacks into a huge one is caught too.
    """
    declared_size = response.headers.get("Content-Length", "")
    if declared_size.isdigit() and int(declared_size) > max_bytes:
        raise ResponseTooLarge(f"The answer is larger than {max_bytes} bytes.")

    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLarge(f"The answer is larger than {max_bytes} bytes.")
        chunks.append(chunk)
    return b"".join(chunks)


def parse_json(body: bytes) -> Any:
    """Turn the body into data, or raise RegistryUnavailable if it is not JSON."""
    try:
        return json.loads(body)
    except ValueError as error:  # includes bad UTF-8, which json.loads reports as a ValueError too
        raise RegistryUnavailable("The npm registry returned an unexpected answer.") from error
