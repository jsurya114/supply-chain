# test_malicious.py: Phase 2, Step 3. The known-malicious check, against a FAKE OSV server (nothing goes online).
# The live test is in test_malicious_live.py.
import json
from collections.abc import Callable

import httpx
import pytest

from app import config
from app.malicious import find_malicious
from app.models import Package
from app.vulnerabilities import http_retry, osv_client
from app.vulnerabilities.cache import LookupCache
from app.vulnerabilities.malicious_ids import is_malicious_id
from app.vulnerabilities.vulnerability_finder import find_vulnerabilities

FLATMAP = Package("flatmap-stream", "0.1.1", False)
EVENT_STREAM = Package("event-stream", "3.3.6", True)
LODASH = Package("lodash", "4.17.21", True)

# What OSV answers for each package (ids), and for each id (the full record). Shaped like the real answers.
IDS = {
    "flatmap-stream@0.1.1": ["GHSA-9x64-5r7x-2q53", "GHSA-mh6f-8j2x-4483", "MAL-2025-20690"],
    "event-stream@3.3.6": ["GHSA-mh6f-8j2x-4483"],  # the real attack on event-stream has NO MAL- id
    "lodash@4.17.21": ["GHSA-r5fr-rjxr-66jc"],
}
RECORDS = {
    "MAL-2025-20690": {"id": "MAL-2025-20690", "summary": "Malicious code in flatmap-stream (npm)"},
    "MAL-2024-1": {"id": "MAL-2024-1", "summary": "Malicious code in other-bad-thing (npm)"},
    "GHSA-mh6f-8j2x-4483": {"id": "GHSA-mh6f-8j2x-4483", "summary": "Critical severity vulnerability that affects event-stream and flatmap-stream"},
    "GHSA-9x64-5r7x-2q53": {"id": "GHSA-9x64-5r7x-2q53", "summary": "x"},
    "GHSA-r5fr-rjxr-66jc": {"id": "GHSA-r5fr-rjxr-66jc", "summary": "y"},
}


class FakeOsv:
    """A pretend OSV.dev. Writes down every request so tests can count them."""

    def __init__(self, ids: dict[str, list[str]] | None = None, records: dict[str, dict] | None = None,
                 override: Callable[[httpx.Request], httpx.Response | None] | None = None) -> None:
        self.ids = IDS if ids is None else ids
        self.records = RECORDS if records is None else records
        self.override = override
        self.batch_requests = 0
        self.record_requests: list[str] = []

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._answer))

    def _answer(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            self.batch_requests += 1
        else:
            self.record_requests.append(request.url.path.rsplit("/", 1)[-1])
        if self.override is not None:
            custom = self.override(request)
            if custom is not None:
                return custom
        if request.url.path.endswith("/querybatch"):
            queries = json.loads(request.content)["queries"]
            results = [{"vulns": [{"id": i} for i in self.ids.get(f"{q['package']['name']}@{q['version']}", [])]} for q in queries]
            return httpx.Response(200, json={"results": results})
        record_id = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=self.records[record_id]) if record_id in self.records else httpx.Response(404, json={})


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    waits: list[float] = []
    monkeypatch.setattr(http_retry.time, "sleep", waits.append)
    return waits


def check(packages: list[Package], osv: FakeOsv, cache: LookupCache | None = None):
    return find_malicious(packages, cache=cache or LookupCache(), http_client=osv.client())


# ---------- finding malware ----------

def test_a_package_with_a_mal_id_is_reported_as_malicious() -> None:
    result = check([FLATMAP], FakeOsv())

    finding = result.findings["flatmap-stream@0.1.1"]
    assert finding.ids == ("MAL-2025-20690",)
    assert finding.summary == "Malicious code in flatmap-stream (npm)"
    assert finding.urls == ("https://osv.dev/vulnerability/MAL-2025-20690",)
    assert "not as a vulnerability" in finding.message
    assert result.unchecked == [] and result.unchecked_count == 0


def test_a_package_with_only_ordinary_advisories_is_not_malicious() -> None:
    result = check([LODASH], FakeOsv())

    assert result.findings == {} and result.unchecked == []


def test_an_advisory_that_says_malicious_but_has_no_mal_id_is_NOT_guessed_to_be_malware() -> None:
    """event-stream 3.3.6 was a real attack, but OSV lists it only as GHSA-... We never guess from the words."""
    osv = FakeOsv()

    result = check([EVENT_STREAM], osv)

    assert result.findings == {}
    assert osv.record_requests == []  # we did not even download the GHSA record: only MAL- ids are looked at


def test_several_mal_ids_on_one_package_are_all_listed_in_order() -> None:
    osv = FakeOsv(ids={"flatmap-stream@0.1.1": ["MAL-2025-20690", "GHSA-x", "MAL-2024-1"]})

    finding = check([FLATMAP], osv).findings["flatmap-stream@0.1.1"]

    assert finding.ids == ("MAL-2024-1", "MAL-2025-20690")
    assert len(finding.urls) == 2


def test_each_package_is_judged_on_its_own() -> None:
    result = check([FLATMAP, EVENT_STREAM, LODASH], FakeOsv())

    assert list(result.findings) == ["flatmap-stream@0.1.1"]


def test_a_withdrawn_malware_report_is_ignored() -> None:
    records = {**RECORDS, "MAL-2025-20690": {"id": "MAL-2025-20690", "withdrawn": "2025-01-01T00:00:00Z", "summary": "x"}}

    assert check([FLATMAP], FakeOsv(records=records)).findings == {}


def test_if_the_report_cannot_be_downloaded_the_id_alone_still_confirms_it() -> None:
    osv = FakeOsv(override=lambda request: httpx.Response(404, json={}) if "/vulns/" in request.url.path else None)

    finding = check([FLATMAP], osv).findings["flatmap-stream@0.1.1"]

    assert finding.ids == ("MAL-2025-20690",) and finding.summary is None


def test_a_hostile_summary_is_cut_short_and_a_non_text_summary_is_dropped() -> None:
    long_one = {**RECORDS, "MAL-2025-20690": {"id": "MAL-2025-20690", "summary": "x" * 10_000}}
    not_text = {**RECORDS, "MAL-2025-20690": {"id": "MAL-2025-20690", "summary": {"a": 1}}}

    assert len(check([FLATMAP], FakeOsv(records=long_one)).findings["flatmap-stream@0.1.1"].summary) == config.MAX_MALWARE_SUMMARY_LENGTH
    assert check([FLATMAP], FakeOsv(records=not_text)).findings["flatmap-stream@0.1.1"].summary is None


@pytest.mark.parametrize("value, expected", [
    ("MAL-2025-20690", True), ("MAL-2022-1", True), ("GHSA-mh6f-8j2x-4483", False), ("CVE-2021-1", False),
    ("mal-2025-1", False), ("MAL-", False), ("MAL-2025/../x", False), ("MAL-2025 1", False), ("", False), (None, False), (5, False),
])
def test_only_ids_that_really_start_with_mal_count(value: object, expected: bool) -> None:
    assert is_malicious_id(value) is expected


# ---------- OSV unavailable: never "clean" ----------

def test_when_osv_is_down_every_package_is_unchecked_not_clean() -> None:
    osv = FakeOsv(override=lambda request: httpx.Response(503))

    result = check([FLATMAP, LODASH], osv)

    assert result.findings == {}
    assert result.unchecked == ["flatmap-stream@0.1.1", "lodash@4.17.21"]
    assert result.unchecked_count == 2


def test_an_osv_outage_is_not_remembered_so_the_next_check_works() -> None:
    cache = LookupCache()
    check([FLATMAP], FakeOsv(override=lambda request: httpx.Response(503)), cache)

    result = check([FLATMAP], FakeOsv(), cache)

    assert result.unchecked == [] and "flatmap-stream@0.1.1" in result.findings


def test_an_answer_that_is_not_json_makes_the_packages_unchecked() -> None:
    osv = FakeOsv(override=lambda request: httpx.Response(200, text="<html>oops</html>"))

    assert check([LODASH], osv).unchecked == ["lodash@4.17.21"]


def test_an_answer_with_the_wrong_number_of_results_makes_the_packages_unchecked() -> None:
    osv = FakeOsv(override=lambda request: httpx.Response(200, json={"results": []}))

    assert check([LODASH, FLATMAP], osv).unchecked == ["flatmap-stream@0.1.1", "lodash@4.17.21"]


def test_one_failed_batch_makes_only_its_own_packages_unchecked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "OSV_BATCH_SIZE", 1)
    monkeypatch.setattr(osv_client, "OSV_BATCH_SIZE", 1)
    state = {"batches": 0}

    def second_batch_fails(request: httpx.Request) -> httpx.Response | None:
        if request.url.path.endswith("/querybatch"):
            state["batches"] += 1
            if state["batches"] >= 2:  # the first batch works; every attempt for the second fails
                return httpx.Response(503)
        return None

    result = check([FLATMAP, LODASH], FakeOsv(override=second_batch_fails))

    assert list(result.findings) == ["flatmap-stream@0.1.1"]  # the packages are asked in the order given
    assert result.unchecked == ["lodash@4.17.21"]


def test_a_batch_bigger_than_the_osv_limit_is_split_into_several_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "OSV_BATCH_SIZE", 2)
    monkeypatch.setattr(osv_client, "OSV_BATCH_SIZE", 2)
    osv = FakeOsv()

    result = check([Package(f"pkg-{n}", "1.0.0", True) for n in range(5)] + [FLATMAP], osv)

    assert osv.batch_requests == 3 and list(result.findings) == ["flatmap-stream@0.1.1"]


# ---------- caching and sharing the vulnerability check's answers ----------

def test_a_second_check_of_the_same_packages_makes_no_requests() -> None:
    cache = LookupCache()
    check([FLATMAP, LODASH], FakeOsv(), cache)
    second = FakeOsv()

    result = check([FLATMAP, LODASH], second, cache)

    assert second.batch_requests == 0 and second.record_requests == []
    assert "flatmap-stream@0.1.1" in result.findings


def test_after_the_vulnerability_check_the_malware_check_asks_osv_for_nothing_new_but_the_report() -> None:
    cache = LookupCache()
    osv = FakeOsv()
    find_vulnerabilities([FLATMAP, LODASH], cache=cache, http_client=osv.client())
    batches_before = osv.batch_requests

    result = find_malicious([FLATMAP, LODASH], cache=cache, http_client=osv.client())

    assert osv.batch_requests == batches_before  # the ids were already remembered
    assert "flatmap-stream@0.1.1" in result.findings


def test_a_malware_report_is_not_listed_as_a_vulnerability_because_the_scan_shows_it_as_a_malware_finding() -> None:
    """The MAL- skip is back (Step 8), in the same commit that shows the malware finding in the scan result."""
    osv = FakeOsv()
    findings = find_vulnerabilities([FLATMAP], cache=LookupCache(), http_client=osv.client())

    ids = [vulnerability.id for vulnerability in findings["flatmap-stream@0.1.1"]]
    assert "GHSA-mh6f-8j2x-4483" in ids and not any(vulnerability_id.startswith("MAL-") for vulnerability_id in ids)  # ordinary advisories stay
    assert "MAL-2025-20690" not in osv.record_requests  # not even downloaded here: the malware check reads it


def test_duplicate_packages_in_the_list_are_checked_once() -> None:
    osv = FakeOsv()

    result = check([FLATMAP, FLATMAP], osv)

    assert osv.record_requests == ["MAL-2025-20690"] and list(result.findings) == ["flatmap-stream@0.1.1"]


def test_an_empty_package_list_makes_no_request() -> None:
    osv = FakeOsv()

    result = check([], osv)

    assert osv.batch_requests == 0 and result.findings == {} and result.unchecked == []


# ---------- OSV answers split into pages (touches Phase 1's osv_client too) ----------

def paged(pages_by_package: dict[str, list[list[str]]], log: list[list[str]] | None = None, fail_on_page: int | None = None):
    """An override for FakeOsv: each package's ids come in pages; every page but the last carries a next_page_token.

    `log` collects, per batch request, the names that were asked about. `fail_on_page` makes that page number fail.
    """
    def answer(request: httpx.Request) -> httpx.Response | None:
        if not request.url.path.endswith("/querybatch"):
            return None
        results = []
        asked = []
        for query in json.loads(request.content)["queries"]:
            key = f"{query['package']['name']}@{query['version']}"
            asked.append(key)
            page = int(query.get("page_token", "page-0").split("-")[1])
            if fail_on_page is not None and page == fail_on_page:
                return httpx.Response(503)
            pages = pages_by_package.get(key, [[]])
            result: dict = {"vulns": [{"id": i} for i in pages[page]]}
            if page + 1 < len(pages):
                result["next_page_token"] = f"page-{page + 1}"
            results.append(result)
        if log is not None:
            log.append(asked)
        return httpx.Response(200, json={"results": results})

    return answer


def test_a_malware_id_on_the_second_page_is_found() -> None:
    pages = {"flatmap-stream@0.1.1": [["GHSA-9x64-5r7x-2q53"], ["MAL-2025-20690"]]}

    result = check([FLATMAP], FakeOsv(override=paged(pages)))

    assert result.findings["flatmap-stream@0.1.1"].ids == ("MAL-2025-20690",) and result.unchecked == []


def test_a_failed_page_makes_the_package_unchecked_never_clean() -> None:
    pages = {"flatmap-stream@0.1.1": [["GHSA-9x64-5r7x-2q53"], ["MAL-2025-20690"]]}
    cache = LookupCache()

    result = check([FLATMAP], FakeOsv(override=paged(pages, fail_on_page=1)), cache)

    assert result.findings == {} and result.unchecked == ["flatmap-stream@0.1.1"]
    assert cache.get(("osv_ids", "flatmap-stream", "0.1.1")) is None  # the half-read list is not remembered


def test_reaching_the_page_limit_makes_the_package_unchecked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "OSV_MAX_PAGES", 3)
    pages = {"flatmap-stream@0.1.1": [[f"GHSA-{n}"] for n in range(10)] + [["MAL-2025-20690"]]}  # the MAL- id is on page 11

    result = check([FLATMAP], FakeOsv(override=paged(pages)))

    assert result.findings == {} and result.unchecked == ["flatmap-stream@0.1.1"]


def test_only_packages_with_more_pages_are_asked_again() -> None:
    log: list[list[str]] = []
    pages = {"flatmap-stream@0.1.1": [["GHSA-1"], ["MAL-2025-20690"]]}

    check([FLATMAP, LODASH], FakeOsv(override=paged(pages, log)))

    assert log == [["flatmap-stream@0.1.1", "lodash@4.17.21"], ["flatmap-stream@0.1.1"]]


def test_the_vulnerability_check_also_reads_every_page_and_lists_each_id_once() -> None:
    pages = {"lodash@4.17.21": [["GHSA-r5fr-rjxr-66jc", "GHSA-xxjr-mmjv-4gpg"], ["GHSA-xxjr-mmjv-4gpg", "GHSA-r5fr-rjxr-66jc"]]}
    osv = FakeOsv(override=paged(pages), records={**RECORDS, "GHSA-xxjr-mmjv-4gpg": {"id": "GHSA-xxjr-mmjv-4gpg", "summary": "z"}})

    ids = osv_client.query_vulnerability_ids(osv.client(), [("lodash", "4.17.21")])

    assert ids == [["GHSA-r5fr-rjxr-66jc", "GHSA-xxjr-mmjv-4gpg"]]


def test_the_vulnerability_check_raises_instead_of_returning_a_short_list_when_a_page_fails() -> None:
    from app.vulnerabilities.errors import VulnerabilityLookupError

    pages = {"lodash@4.17.21": [["GHSA-r5fr-rjxr-66jc"], ["GHSA-xxjr-mmjv-4gpg"]]}

    with pytest.raises(VulnerabilityLookupError):
        osv_client.query_vulnerability_ids(FakeOsv(override=paged(pages, fail_on_page=1)).client(), [("lodash", "4.17.21")])
