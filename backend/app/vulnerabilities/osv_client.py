# osv_client.py: the only file that talks to OSV.dev over the internet.
# It asks two questions:
#   1. "Which of these packages have known vulnerabilities?" (one batch request)
#   2. "Give me the full details of vulnerability X." (one request each)
# Retrying and friendly errors are handled by http_retry.py.
from typing import Any

import httpx

from app import config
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
    A package with a very long answer comes back in pages; we follow them (at most OSV_MAX_PAGES). If a page fails,
    or pages are still left after the limit, this RAISES instead of returning a short list: a half-read answer must
    never look like "no problems found".
    """
    ids_per_package: list[list[str]] = []
    for start in range(0, len(packages), OSV_BATCH_SIZE):
        chunk = packages[start : start + OSV_BATCH_SIZE]
        ids_per_package.extend(query_chunk_with_all_pages(http_client, chunk))
    return ids_per_package


def query_chunk_with_all_pages(http_client: httpx.Client, chunk: list[tuple[str, str]]) -> list[list[str]]:
    """One batch of packages: ask, then keep asking for the next page of every package that has more."""
    ids_per_package: list[list[str]] = [[] for _ in chunk]
    page_tokens: dict[int, str | None] = {index: None for index in range(len(chunk))}  # package position -> token of the page to ask for

    for _round in range(config.OSV_MAX_PAGES):
        asking = list(page_tokens)
        queries = []
        for index in asking:
            name, version = chunk[index]
            query: dict[str, Any] = {"package": {"name": name, "ecosystem": OSV_ECOSYSTEM}, "version": version}
            if page_tokens[index] is not None:
                query["page_token"] = page_tokens[index]
            queries.append(query)

        response = send_request_with_retries(http_client, SERVICE_NAME, "POST", OSV_QUERY_BATCH_URL, json={"queries": queries})
        results = parse_json_or_fail(response, SERVICE_NAME).get("results", [])
        if len(results) != len(asking):
            raise VulnerabilityLookupError("OSV.dev returned an unexpected answer. Please try again.")

        page_tokens = {}
        for index, result in zip(asking, results):
            ids_per_package[index].extend(vuln["id"] for vuln in result.get("vulns", []))
            if result.get("next_page_token"):
                page_tokens[index] = result["next_page_token"]
        if not page_tokens:
            return [list(dict.fromkeys(ids)) for ids in ids_per_package]  # same ids, no repeats, same order

    raise VulnerabilityLookupError("OSV.dev has more results than we are willing to read. Please try again later.")


def fetch_vulnerability_record(http_client: httpx.Client, vulnerability_id: str) -> dict[str, Any]:
    """Download the full OSV record (summary, details, severity, fixed versions).

    Example: fetch_vulnerability_record(client, "GHSA-35jh-r3h4-6jhm") -> {"id": ..., "details": ...}
    """
    response = send_request_with_retries(http_client, SERVICE_NAME, "GET", OSV_VULN_URL.format(vuln_id=vulnerability_id))
    return parse_json_or_fail(response, SERVICE_NAME)
