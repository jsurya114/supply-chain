# test_epss.py: checks EPSS lookups with a fake FIRST.org server (no real internet).
# The scores in the fake data are the real values FIRST.org returned for these CVEs.
import httpx
import pytest

from app.models import Vulnerability
from app.vulnerabilities import http_retry
from app.vulnerabilities.cache import LookupCache
from app.vulnerabilities.epss_client import fetch_epss_scores, read_score
from app.vulnerabilities.epss_finder import add_epss_scores
from app.vulnerabilities.errors import VulnerabilityLookupError

REAL_SCORES = {"CVE-2021-44228": "0.999990000", "CVE-2021-23337": "0.206080000"}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http_retry.time, "sleep", lambda seconds: None)


class FakeEpss:
    """A pretend FIRST.org that counts requests and knows only REAL_SCORES."""

    def __init__(self) -> None:
        self.requests: list[list[str]] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        asked = request.url.params["cve"].split(",")
        self.requests.append(asked)
        data = [{"cve": cve, "epss": REAL_SCORES[cve], "percentile": "0.9"} for cve in asked if cve in REAL_SCORES]
        return httpx.Response(200, json={"status": "OK", "data": data})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))


def make_vulnerability(vulnerability_id: str, aliases: list[str]) -> Vulnerability:
    return Vulnerability(
        id=vulnerability_id, aliases=aliases, package_name="demo", package_version="1.0.0", summary="",
        description="", cvss_score=7.0, cvss_vector=None, cvss_is_estimated=False,
        severity_label="High", fixed_version=None,
    )


def test_fetches_scores_as_numbers() -> None:
    scores = fetch_epss_scores(FakeEpss().client(), ["CVE-2021-44228", "CVE-2021-23337"])
    assert scores == {"CVE-2021-44228": 0.99999, "CVE-2021-23337": 0.20608}


def test_unknown_cve_is_missing_from_the_result() -> None:
    assert fetch_epss_scores(FakeEpss().client(), ["CVE-2099-0000"]) == {}


def test_many_cves_are_split_into_batches_of_100() -> None:
    fake = FakeEpss()
    fetch_epss_scores(fake.client(), [f"CVE-2020-{number:04d}" for number in range(250)])
    assert [len(batch) for batch in fake.requests] == [100, 100, 50]


@pytest.mark.parametrize("row", [{"cve": "CVE-1"}, {"cve": "CVE-1", "epss": "abc"}, {"cve": "CVE-1", "epss": "1.5"}, {"cve": "CVE-1", "epss": None}])
def test_broken_rows_are_ignored(row: dict) -> None:
    assert read_score(row) is None


def test_service_down_gives_a_friendly_error() -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(503)))
    with pytest.raises(VulnerabilityLookupError, match="EPSS \\(FIRST.org\\) had a server problem"):
        fetch_epss_scores(client, ["CVE-2021-44228"])


def test_scores_are_attached_to_vulnerabilities() -> None:
    log4shell = make_vulnerability("GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228"])
    lodash = make_vulnerability("GHSA-35jh-r3h4-6jhm", ["CVE-2021-23337"])
    findings = {"log4j@2.14.1": [log4shell], "lodash@4.17.15": [lodash]}

    add_epss_scores(findings, cache=LookupCache(), http_client=FakeEpss().client())

    assert log4shell.epss_score == 0.99999
    assert lodash.epss_score == 0.20608


def test_highest_score_wins_when_a_vulnerability_has_several_cves() -> None:
    both = make_vulnerability("GHSA-both", ["CVE-2021-23337", "CVE-2021-44228"])
    add_epss_scores({"demo@1.0.0": [both]}, cache=LookupCache(), http_client=FakeEpss().client())
    assert both.epss_score == 0.99999


def test_no_cve_or_no_data_leaves_none_and_unknown_cves_are_not_zero() -> None:
    ghsa_only = make_vulnerability("GHSA-no-cve", [])
    unknown = make_vulnerability("GHSA-new", ["CVE-2099-0000"])
    add_epss_scores({"demo@1.0.0": [ghsa_only, unknown]}, cache=LookupCache(), http_client=FakeEpss().client())
    assert ghsa_only.epss_score is None
    assert unknown.epss_score is None


def test_nothing_to_ask_means_no_request() -> None:
    fake = FakeEpss()
    add_epss_scores({"demo@1.0.0": [make_vulnerability("GHSA-no-cve", [])]}, cache=LookupCache(), http_client=fake.client())
    add_epss_scores({}, cache=LookupCache(), http_client=fake.client())
    assert fake.requests == []


def test_second_run_uses_the_cache_including_remembered_no_data() -> None:
    fake = FakeEpss()
    cache = LookupCache()
    findings = {"demo@1.0.0": [make_vulnerability("a", ["CVE-2021-23337"]), make_vulnerability("b", ["CVE-2099-0000"])]}

    add_epss_scores(findings, cache=cache, http_client=fake.client())
    add_epss_scores(findings, cache=cache, http_client=fake.client())

    assert len(fake.requests) == 1  # the unknown CVE was remembered too, so not asked again
