# epss_finder.py: adds the EPSS exploit probability to every vulnerability from Step 2.
# Works in one request per 100 CVEs, and remembers answers in the cache.
import httpx

from app.models import Vulnerability
from app.vulnerabilities.cache import LookupCache, shared_cache
from app.vulnerabilities.epss_client import fetch_epss_scores


def add_epss_scores(
    findings: dict[str, list[Vulnerability]],
    cache: LookupCache | None = None,
    http_client: httpx.Client | None = None,
) -> None:
    """Fill in `epss_score` on every vulnerability (changes the objects in place).

    Takes: the result of find_vulnerabilities().
    A vulnerability with several CVE ids gets the HIGHEST of their scores.
    One with no CVE id (for example a GHSA-only entry) or no EPSS data stays None;
    the scoring step treats None as "no known exploit data".
    Raises VulnerabilityLookupError if FIRST.org cannot be reached.
    """
    cache = cache if cache is not None else shared_cache
    all_vulnerabilities = [vulnerability for group in findings.values() for vulnerability in group]
    wanted_cve_ids = sorted({cve_id for vulnerability in all_vulnerabilities for cve_id in vulnerability.cve_ids})
    if not wanted_cve_ids:
        return  # nothing to ask, so make no request at all

    owns_client = http_client is None
    client = http_client if http_client is not None else httpx.Client()
    try:
        score_by_cve = look_up_scores(wanted_cve_ids, cache, client)
    finally:
        if owns_client:
            client.close()

    for vulnerability in all_vulnerabilities:
        known_scores = [score_by_cve[cve_id] for cve_id in vulnerability.cve_ids if score_by_cve.get(cve_id) is not None]
        vulnerability.epss_score = max(known_scores) if known_scores else None


def look_up_scores(cve_ids: list[str], cache: LookupCache, client: httpx.Client) -> dict[str, float | None]:
    """Get a score (or None = "EPSS has no data") for each CVE, asking only about uncached ones."""
    score_by_cve: dict[str, float | None] = {}
    cve_ids_to_ask: list[str] = []

    for cve_id in cve_ids:
        remembered = cache.get(("epss", cve_id))
        if remembered is None:
            cve_ids_to_ask.append(cve_id)
        else:
            score_by_cve[cve_id] = remembered["score"]  # wrapped in a dict so "no data" is remembered too

    if cve_ids_to_ask:
        fresh_scores = fetch_epss_scores(client, cve_ids_to_ask)
        for cve_id in cve_ids_to_ask:
            score = fresh_scores.get(cve_id)
            cache.set(("epss", cve_id), {"score": score})
            score_by_cve[cve_id] = score
    return score_by_cve
