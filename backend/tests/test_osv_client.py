# test_osv_client.py: checks timeouts, rate limits and bad answers using a fake
# internet (httpx.MockTransport), so no real request is made and tests run instantly.
import httpx
import pytest

from app.vulnerabilities import http_retry, osv_client
from app.vulnerabilities.errors import VulnerabilityLookupError


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Skip the real sleeping between retries, but remember how long we WOULD have waited."""
    waits: list[float] = []
    monkeypatch.setattr(http_retry.time, "sleep", waits.append)
    return waits


def make_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_batch_query_returns_ids_in_package_order() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "GHSA-2"}]}, {}]})

    ids = osv_client.query_vulnerability_ids(make_client(handler), [("lodash", "4.17.15"), ("express", "4.17.1")])
    assert ids == [["GHSA-1", "GHSA-2"], []]


def test_batch_request_body_uses_the_npm_ecosystem() -> None:
    seen_bodies: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_bodies.append(request.content)
        return httpx.Response(200, json={"results": [{}]})

    osv_client.query_vulnerability_ids(make_client(handler), [("lodash", "4.17.15")])
    assert b'"ecosystem":"npm"' in seen_bodies[0].replace(b" ", b"")


def test_rate_limit_is_retried_then_succeeds(no_waiting: list[float]) -> None:
    answers = iter([httpx.Response(429, headers={"Retry-After": "3"}), httpx.Response(200, json={"results": [{}]})])
    ids = osv_client.query_vulnerability_ids(make_client(lambda request: next(answers)), [("lodash", "4.17.15")])
    assert ids == [[]]
    assert no_waiting == [3.0]  # obeyed the server's Retry-After


def test_rate_limit_that_never_clears_gives_a_friendly_error() -> None:
    client = make_client(lambda request: httpx.Response(429))
    with pytest.raises(VulnerabilityLookupError, match="rate limiting"):
        osv_client.query_vulnerability_ids(client, [("lodash", "4.17.15")])


def test_timeout_gives_a_friendly_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(VulnerabilityLookupError, match="took too long"):
        osv_client.fetch_vulnerability_record(make_client(handler), "GHSA-1")


def test_server_error_is_retried_then_reported() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(503)

    with pytest.raises(VulnerabilityLookupError, match="server problem"):
        osv_client.fetch_vulnerability_record(make_client(handler), "GHSA-1")
    assert len(calls) == 3  # HTTP_MAX_ATTEMPTS


def test_client_error_is_not_retried() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(400)

    with pytest.raises(VulnerabilityLookupError, match="rejected the request"):
        osv_client.fetch_vulnerability_record(make_client(handler), "GHSA-1")
    assert len(calls) == 1


def test_wrong_number_of_results_is_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, json={"results": []}))
    with pytest.raises(VulnerabilityLookupError, match="unexpected answer"):
        osv_client.query_vulnerability_ids(client, [("lodash", "4.17.15")])


def test_non_json_answer_is_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, text="<html>oops</html>"))
    with pytest.raises(VulnerabilityLookupError, match="unexpected answer"):
        osv_client.fetch_vulnerability_record(client, "GHSA-1")


def test_wait_time_is_capped() -> None:
    assert http_retry.choose_wait_seconds(1.0, "999") == 10.0
    assert http_retry.choose_wait_seconds(2.0, None) == 2.0
    assert http_retry.choose_wait_seconds(2.0, "soon") == 2.0
