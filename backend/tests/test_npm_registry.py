# test_npm_registry.py: Phase 2, Step 2. Registry facts for each package, using a FAKE network that answers
# with real recorded files. Nothing here touches the internet; the live test is in test_npm_registry_live.py.
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from app import config
from app.models import Package
from app.npm_registry import find_package_metadata, metadata_finder, registry_requests
from app.npm_registry.errors import PackageNotFound, RegistryUnavailable, RequestRejected, ResponseTooLarge
from app.npm_registry.metadata_parser import (
    build_metadata_from_history,
    parse_time,
    read_install_scripts,
    read_maintainers,
    read_repository_url,
    read_weekly_downloads,
)
from app.vulnerabilities.cache import LookupCache
from tests.registry_helpers import FakeRegistry, always, package

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Skip the real sleeping between retries, but remember how long we WOULD have waited."""
    waits: list[float] = []
    monkeypatch.setattr(registry_requests.time, "sleep", waits.append)
    return waits


def look_up(packages: list[Package], registry: FakeRegistry, cache: LookupCache | None = None):
    return find_package_metadata(packages, cache=cache or LookupCache(), http_client=registry.client(), now=NOW)


# ---------- the facts, from real recorded answers ----------

def test_a_healthy_popular_package() -> None:
    result = look_up([package("lodash", "4.17.21")], FakeRegistry())
    card = result.metadata["lodash@4.17.21"]

    assert result.unavailable == []
    assert (card.name, card.version, card.fetched_at) == ("lodash", "4.17.21", NOW)
    assert card.first_published == datetime(2012, 4, 23, 16, 37, 11, 912000, tzinfo=timezone.utc)
    assert card.last_release > datetime(2021, 2, 20, tzinfo=timezone.utc)
    assert card.release_count == 117
    assert card.maintainers == ["jdalton"]
    assert (card.publisher, card.previous_publisher) == ("bnjmnt4n", "bnjmnt4n")
    assert card.weekly_downloads == 190_552_547
    assert card.install_scripts == {}
    assert card.repository_url == "git+https://github.com/lodash/lodash.git"
    assert card.has_provenance is False


def test_an_install_script_is_kept_as_plain_text() -> None:
    card = look_up([package("core-js", "2.6.11")], FakeRegistry()).metadata["core-js@2.6.11"]

    assert card.install_scripts == {"postinstall": "node -e \"try{require('./postinstall')}catch(e){}\""}


def test_a_scoped_package_is_asked_for_with_an_encoded_slash_and_shows_provenance() -> None:
    registry = FakeRegistry()

    card = look_up([package("@babel/core", "7.29.13")], registry).metadata["@babel/core@7.29.13"]

    assert "https://registry.npmjs.org/@babel%2Fcore" in registry.requests
    assert card.has_provenance is True
    assert card.first_published == datetime(2017, 10, 30, 18, 36, 15, 121000, tzinfo=timezone.utc)
    assert card.weekly_downloads == 270_222_580
    assert len(card.maintainers) == 4


def test_downloads_for_several_plain_names_are_asked_in_one_request() -> None:
    registry = FakeRegistry()

    result = look_up([package("lodash", "4.17.21"), package("core-js", "2.6.11"), package("left-pad", "1.3.0")], registry)

    assert len(registry.downloads_requests()) == 1
    assert result.metadata["left-pad@1.3.0"].weekly_downloads == 1_992_265
    assert result.metadata["core-js@2.6.11"].weekly_downloads == 90_816_568
    assert result.metadata["left-pad@1.3.0"].maintainers == ["stevemao", "westlac"]


def test_two_versions_of_one_package_cost_one_registry_request() -> None:
    registry = FakeRegistry()

    result = look_up([package("lodash", "4.17.20"), package("lodash", "4.17.21"), package("lodash", "4.17.21")], registry)

    assert len(registry.history_requests()) == 1
    assert sorted(result.metadata) == ["lodash@4.17.20", "lodash@4.17.21"]
    assert result.metadata["lodash@4.17.20"].publisher == "bnjmnt4n"


def test_a_version_the_registry_no_longer_lists_still_gets_the_package_level_facts() -> None:
    """Like event-stream 3.3.6, which was removed: we know the package, but nothing about that version."""
    card = look_up([package("lodash", "9.9.9")], FakeRegistry()).metadata["lodash@9.9.9"]

    assert card.first_published is not None and card.release_count == 117
    assert (card.publisher, card.previous_publisher, card.has_provenance, card.install_scripts) == (None, None, None, {})
    assert card.partial is True  # this version's checks could not be made, so it must not look complete


# ---------- remembering answers ----------

def test_a_second_scan_of_the_same_packages_makes_no_requests() -> None:
    cache = LookupCache()
    look_up([package("lodash", "4.17.21")], FakeRegistry(), cache)
    second_registry = FakeRegistry()

    result = look_up([package("lodash", "4.17.21")], second_registry, cache)

    assert second_registry.requests == []
    assert result.metadata["lodash@4.17.21"].release_count == 117


def test_a_new_version_of_a_known_package_is_asked_about_again() -> None:
    cache = LookupCache()
    look_up([package("lodash", "4.17.21")], FakeRegistry(), cache)
    second_registry = FakeRegistry()

    look_up([package("lodash", "4.17.20")], second_registry, cache)

    assert len(second_registry.history_requests()) == 1


def test_an_unknown_package_gets_a_blank_card_which_is_remembered_but_is_not_an_outage() -> None:
    cache = LookupCache()
    result = look_up([package("not-on-the-registry", "1.0.0")], FakeRegistry(), cache)
    card = result.metadata["not-on-the-registry@1.0.0"]

    assert result.unavailable == []
    assert (card.first_published, card.release_count, card.maintainers, card.publisher, card.weekly_downloads) == (None, None, None, None, None)
    second_registry = FakeRegistry()
    look_up([package("not-on-the-registry", "1.0.0")], second_registry, cache)
    assert second_registry.requests == []


def test_a_refused_request_is_listed_as_unavailable_so_it_never_looks_clean() -> None:
    cache = LookupCache()
    result = look_up([package("lodash", "4.17.21")], FakeRegistry(override=lambda request: httpx.Response(403) if request.url.host == "registry.npmjs.org" else None), cache)

    assert result.unavailable == ["lodash@4.17.21"]
    assert result.metadata["lodash@4.17.21"].release_count is None
    assert cache.get(("registry_metadata", "lodash", "4.17.21")) is None  # not remembered


# ---------- retries ----------

def test_a_server_error_is_retried_with_growing_waits_and_then_succeeds(no_waiting: list[float]) -> None:
    attempts = iter([503, 503])

    def flaky(request: httpx.Request) -> httpx.Response | None:
        if request.url.host == "registry.npmjs.org":
            status = next(attempts, None)
            return httpx.Response(status) if status else None
        return None

    result = look_up([package("lodash", "4.17.21")], FakeRegistry(override=flaky))

    assert result.metadata["lodash@4.17.21"].release_count == 117
    assert result.unavailable == []
    assert no_waiting == [1.0, 2.0]


def test_rate_limiting_obeys_retry_after(no_waiting: list[float]) -> None:
    answers = iter([httpx.Response(429, headers={"Retry-After": "3"})])
    registry = FakeRegistry(override=lambda request: next(answers, None) if request.url.host == "registry.npmjs.org" else None)

    result = look_up([package("lodash", "4.17.21")], registry)

    assert result.metadata["lodash@4.17.21"].release_count == 117
    assert no_waiting == [3.0]


def test_a_429_from_the_downloads_service_is_retried_and_obeys_retry_after(no_waiting: list[float]) -> None:
    answers = iter([httpx.Response(429, headers={"Retry-After": "4"})])
    registry = FakeRegistry(override=lambda request: next(answers, None) if request.url.host == "api.npmjs.org" else None)

    card = look_up([package("@babel/core", "7.29.13")], registry).metadata["@babel/core@7.29.13"]

    assert card.weekly_downloads == 270_222_580
    assert no_waiting == [4.0]
    assert len(registry.downloads_requests()) == 2


def test_a_complete_card_is_not_marked_partial() -> None:
    result = look_up([package("lodash", "4.17.21")], FakeRegistry())

    assert result.partial == [] and result.metadata["lodash@4.17.21"].partial is False


def test_a_partial_card_stays_partial_when_it_comes_from_the_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REGISTRY_MAX_RESPONSE_BYTES", 1000)
    cache = LookupCache()
    look_up([package("lodash", "4.17.21")], FakeRegistry(), cache)
    second_registry = FakeRegistry()

    result = look_up([package("lodash", "4.17.21")], second_registry, cache)

    assert second_registry.requests == [] and result.partial == ["lodash@4.17.21"]


def test_a_timeout_is_retried() -> None:
    attempts = iter([True])

    def slow_once(request: httpx.Request) -> httpx.Response | None:
        if request.url.host == "registry.npmjs.org" and next(attempts, False):
            raise httpx.ReadTimeout("slow", request=request)
        return None

    assert look_up([package("lodash", "4.17.21")], FakeRegistry(override=slow_once)).unavailable == []


# ---------- the registry is down ----------

def test_when_the_registry_is_down_the_scan_still_finishes_with_blank_cards() -> None:
    cache = LookupCache()

    result = look_up([package("lodash", "4.17.21"), package("core-js", "2.6.11")], FakeRegistry(override=always(503)), cache)

    assert result.unavailable == ["core-js@2.6.11", "lodash@4.17.21"]
    for card in result.metadata.values():
        assert (card.first_published, card.release_count, card.maintainers, card.publisher, card.weekly_downloads) == (None, None, None, None, None)
        assert card.install_scripts == {} and card.fetched_at == NOW
    # An outage is never remembered, so the next scan tries again.
    assert cache.get(("registry_metadata", "lodash", "4.17.21")) is None
    assert look_up([package("lodash", "4.17.21")], FakeRegistry(), cache).metadata["lodash@4.17.21"].release_count == 117


def test_a_connection_error_is_an_outage_not_a_crash() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no network", request=request)

    result = look_up([package("lodash", "4.17.21")], FakeRegistry(override=refuse))

    assert result.unavailable == ["lodash@4.17.21"]


def test_after_a_few_failures_in_a_row_it_stops_asking(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REGISTRY_MAX_WORKERS", 1)  # one at a time, so the count is exact
    registry = FakeRegistry(override=always(503))
    many = [package(f"package-{number}", "1.0.0") for number in range(30)]

    result = look_up(many, registry)

    # 3 packages x 3 attempts each, then it gives up for the other 27.
    assert len(registry.history_requests()) == config.REGISTRY_FAILURES_BEFORE_GIVING_UP * config.HTTP_MAX_ATTEMPTS
    assert len(result.unavailable) == 30
    assert len(result.metadata) == 30
    assert result.skipped_for_time == []  # these were failures, not a budget problem


def test_the_time_budget_stops_the_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REGISTRY_TOTAL_BUDGET_SECONDS", 0)
    registry = FakeRegistry()

    result = look_up([package("lodash", "4.17.21"), package("core-js", "2.6.11")], registry)

    assert registry.requests == []
    assert result.unavailable == ["core-js@2.6.11", "lodash@4.17.21"]
    assert result.skipped_for_time == ["core-js@2.6.11", "lodash@4.17.21"]  # never asked, and the scan can say how many
    assert result.skipped_for_time_count == 2


def test_if_only_the_downloads_service_fails_the_other_facts_still_arrive() -> None:
    registry = FakeRegistry(override=lambda request: httpx.Response(503) if request.url.host == "api.npmjs.org" else None)

    result = look_up([package("lodash", "4.17.21")], registry)

    card = result.metadata["lodash@4.17.21"]
    assert result.unavailable == []
    assert (card.weekly_downloads, card.release_count) == (None, 117)


def test_an_answer_that_is_not_json_is_an_outage_and_is_not_retried() -> None:
    registry = FakeRegistry(override=lambda request: httpx.Response(200, text="<html>maintenance</html>") if request.url.host == "registry.npmjs.org" else None)

    result = look_up([package("lodash", "4.17.21")], registry)

    assert result.unavailable == ["lodash@4.17.21"]
    assert len(registry.history_requests()) == 1


def test_redirects_are_not_followed() -> None:
    redirect = httpx.Response(302, headers={"Location": "http://evil.example/steal"})
    registry = FakeRegistry(override=lambda request: redirect if request.url.host == "registry.npmjs.org" else None)

    result = look_up([package("lodash", "4.17.21")], registry)

    assert result.unavailable == ["lodash@4.17.21"]
    assert all("evil.example" not in address for address in registry.requests)


# ---------- being polite ----------

def test_only_a_limited_number_of_requests_run_at_the_same_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REGISTRY_MAX_WORKERS", 3)
    registry = FakeRegistry(delay=0.02)

    look_up([package(f"unknown-{number}", "1.0.0") for number in range(12)], registry)

    assert 2 <= registry.peak_in_flight <= 3  # real parallelism, but never more than the limit


def test_the_downloads_service_gets_fewer_parallel_requests_than_the_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "DOWNLOADS_MAX_WORKERS", 2)
    registry = FakeRegistry(delay=0.02)

    look_up([package(f"@scope/name-{number}", "1.0.0") for number in range(10)], registry)  # scoped names: one request each

    downloads_peak = registry.peak_in_flight_for("api.npmjs.org")
    assert 1 <= downloads_peak <= 2


# ---------- big answers ----------

def test_a_huge_history_falls_back_to_the_small_one_version_document(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REGISTRY_MAX_RESPONSE_BYTES", 1000)  # the lodash history is about 27 000 bytes
    registry = FakeRegistry()

    result = look_up([package("lodash", "4.17.21")], registry)
    card = result.metadata["lodash@4.17.21"]

    assert "https://registry.npmjs.org/lodash/4.17.21" in registry.requests
    assert (card.publisher, card.has_provenance, card.repository_url) == ("bnjmnt4n", False, "git+https://github.com/lodash/lodash.git")
    assert result.partial == ["lodash@4.17.21"] and result.unavailable == []
    # Only facts about this one version are known; the history facts stay None.
    assert (card.first_published, card.release_count, card.maintainers, card.previous_publisher) == (None, None, None, None)


def test_if_even_the_small_document_is_too_big_the_package_is_unavailable_not_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REGISTRY_MAX_RESPONSE_BYTES", 1000)
    monkeypatch.setattr(config, "REGISTRY_VERSION_MAX_RESPONSE_BYTES", 10)  # smaller than any real answer
    cache = LookupCache()

    result = look_up([package("lodash", "4.17.21")], FakeRegistry(), cache)

    assert result.unavailable == ["lodash@4.17.21"]
    assert cache.get(("registry_metadata", "lodash", "4.17.21")) is None


def test_a_version_the_small_document_service_does_not_list_is_partial_not_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REGISTRY_MAX_RESPONSE_BYTES", 1000)  # the history is "too big", so the version document is used

    result = look_up([package("lodash", "9.9.9")], FakeRegistry())  # the fake has no such version document: HTTP 404

    assert result.partial == ["lodash@9.9.9"] and result.unavailable == []


@pytest.mark.parametrize("answer", [{}, {"name": "lodash"}, {"versions": "none"}, [], "text", 5])
def test_a_registry_answer_without_a_list_of_versions_is_unavailable_and_not_remembered(answer: object) -> None:
    cache = LookupCache()
    registry = FakeRegistry(override=lambda request: httpx.Response(200, json=answer) if request.url.host == "registry.npmjs.org" else None)

    result = look_up([package("lodash", "4.17.21")], registry, cache)

    assert result.unavailable == ["lodash@4.17.21"]
    assert cache.get(("registry_metadata", "lodash", "4.17.21")) is None


def test_several_answers_without_versions_do_not_stop_the_lookup_of_other_packages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REGISTRY_MAX_WORKERS", 1)  # one at a time, so the order is fixed
    odd = [package(f"unpublished-{number}", "1.0.0") for number in range(config.REGISTRY_FAILURES_BEFORE_GIVING_UP + 2)]
    registry = FakeRegistry(override=lambda request: httpx.Response(200, json={"name": "x"}) if "unpublished-" in request.url.path else None)

    result = look_up(odd + [package("lodash", "4.17.21")], registry)

    assert result.metadata["lodash@4.17.21"].release_count == 117  # still looked up after all the odd answers
    assert len(result.unavailable) == len(odd) and "lodash@4.17.21" not in result.unavailable


def test_the_size_limit_counts_what_is_actually_received_even_without_a_content_length() -> None:
    def endless() -> "iter":
        for _ in range(100):
            yield b"x" * 100

    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, content=endless())))

    with pytest.raises(ResponseTooLarge):
        registry_requests.get_json(client, "https://registry.npmjs.org/big", max_bytes=1000)


def test_the_size_limit_also_uses_a_declared_content_length() -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, headers={"Content-Length": "5000"}, content=b"x" * 5000)))

    with pytest.raises(ResponseTooLarge):
        registry_requests.get_json(client, "https://registry.npmjs.org/big", max_bytes=1000)


def test_get_json_raises_the_matching_error_for_each_kind_of_failure() -> None:
    def client_for(status: int) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(status, json={})))

    with pytest.raises(PackageNotFound):
        registry_requests.get_json(client_for(404), "https://registry.npmjs.org/x", 1000)
    with pytest.raises(PackageNotFound):
        registry_requests.get_json(client_for(410), "https://registry.npmjs.org/x", 1000)
    with pytest.raises(RequestRejected):
        registry_requests.get_json(client_for(400), "https://registry.npmjs.org/x", 1000)
    with pytest.raises(RegistryUnavailable):
        registry_requests.get_json(client_for(500), "https://registry.npmjs.org/x", 1000)


# ---------- safety ----------

@pytest.mark.parametrize(
    "name, version",
    [("lodash", "1.0.0+/../../x"), ("lodash", "1.0.0+a/b"), ("lodash", "1.0.0+a b"), ("lodash/../../etc/passwd", "1.0.0"), ("lodash?x=1", "1.0.0"), ("Lodash", "1.0.0"), ("", "1.0.0"), ("lodash", "1.0.0/../../x"), ("lodash", "1.0.0 && curl evil")],
)
def test_odd_names_and_versions_never_reach_a_web_address(name: str, version: str) -> None:
    registry = FakeRegistry()

    result = look_up([package(name, version)], registry)

    assert registry.requests == []
    assert result.unavailable == [f"{name}@{version}"]  # not checked, so never shown as clean
    assert result.metadata[f"{name}@{version}"].release_count is None


def test_a_version_with_build_metadata_is_asked_for_safely() -> None:
    registry = FakeRegistry()

    look_up([package("lodash", "4.17.21+build.5")], registry)

    assert "https://registry.npmjs.org/lodash" in registry.requests  # the whole history is asked for, as for any version


def test_a_version_can_never_add_a_path_part_to_the_address() -> None:
    assert metadata_finder.registry_address("lodash", "1.0.0+x/../y") == "https://registry.npmjs.org/lodash/1.0.0%2Bx%2F..%2Fy"


def test_text_from_the_registry_is_only_read_never_run() -> None:
    """The code of the finder, parser and request helper never runs, imports or evaluates what it reads."""
    forbidden = ("subprocess", "os.system", "eval(", "exec(", "pickle", "importlib", "__import__", "compile(", "shell=True")
    for source_file in Path(metadata_finder.__file__).parent.glob("*.py"):
        text = source_file.read_text()
        code_only = "\n".join(line.split("#")[0] for line in text.splitlines())  # comments may talk about it
        for word in forbidden:
            assert word not in code_only, f"{source_file.name} uses {word}"


# ---------- reading hostile or broken answers ----------

def test_a_history_full_of_wrong_types_gives_unknowns_instead_of_crashing() -> None:
    nonsense = {
        "time": ["not", "a", "dict"], "versions": {"1.0.0": "not a dict"}, "maintainers": "nobody",
        "repository": 42, "dist-tags": None,
    }

    card = build_metadata_from_history("demo", "1.0.0", nonsense, None, NOW)

    assert (card.first_published, card.last_release, card.maintainers, card.publisher, card.repository_url) == (None, None, None, None, None)
    assert card.release_count == 1 and card.install_scripts == {}


@pytest.mark.parametrize("answer", [None, [], "text", 7, {}])
def test_a_history_that_is_not_a_dictionary_gives_a_blank_card(answer: object) -> None:
    card = build_metadata_from_history("demo", "1.0.0", answer, 5, NOW)

    assert (card.first_published, card.release_count, card.publisher) == (None, None, None)
    assert card.weekly_downloads == 5


def test_long_text_from_the_registry_is_cut_short() -> None:
    history = {
        "maintainers": [{"name": f"person-{number}"} for number in range(500)] + [{"name": "x" * 10_000}],
        "versions": {"1.0.0": {"_npmUser": {"name": "y" * 10_000}, "scripts": {"postinstall": "z" * 100_000}, "repository": "r" * 10_000}},
    }

    card = build_metadata_from_history("demo", "1.0.0", history, None, NOW)

    assert len(card.maintainers) == config.MAX_MAINTAINERS_KEPT
    assert len(card.publisher) == config.MAX_TEXT_LENGTH
    assert len(card.repository_url) == config.MAX_TEXT_LENGTH
    assert len(card.install_scripts["postinstall"]) == config.MAX_SCRIPT_TEXT_LENGTH
    assert card.install_scripts_truncated is True  # a very long install script is recorded, so a later step can treat it as suspicious


def test_a_normal_install_script_is_not_marked_truncated() -> None:
    history = {"versions": {"1.0.0": {"scripts": {"postinstall": "node install.js"}}}}

    assert build_metadata_from_history("demo", "1.0.0", history, None, NOW).install_scripts_truncated is False


def test_only_the_install_time_scripts_are_kept() -> None:
    document = {"scripts": {"test": "jest", "build": "tsc", "preinstall": "echo hi", "postinstall": "  ", "install": 5, "prepare": "husky"}}

    assert read_install_scripts(document) == {"preinstall": "echo hi"}


def test_a_hostile_script_is_stored_as_text_and_nothing_else_happens(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    history = {"versions": {"1.0.0": {"scripts": {"postinstall": f"touch {marker}; node -e \"require('child_process').exec('id')\""}}}}

    card = build_metadata_from_history("demo", "1.0.0", history, None, NOW)

    assert "touch" in card.install_scripts["postinstall"]
    assert not marker.exists()


# ---------- small readers ----------

@pytest.mark.parametrize(
    "text, expected",
    [
        ("2012-04-23T16:37:11.912Z", datetime(2012, 4, 23, 16, 37, 11, 912000, tzinfo=timezone.utc)),
        ("2020-01-01T00:00:00", datetime(2020, 1, 1, tzinfo=timezone.utc)),
        ("yesterday", None), (None, None), (20120423, None), ("", None),
    ],
)
def test_parse_time(text: object, expected: datetime | None) -> None:
    assert parse_time(text) == expected


@pytest.mark.parametrize(
    "answer, expected",
    [({"downloads": 5}, 5), ({"downloads": 0}, 0), ({"downloads": -1}, None), ({"downloads": True}, None),
     ({"downloads": "5"}, None), ({}, None), (None, None), ([], None)],
)
def test_read_weekly_downloads(answer: object, expected: int | None) -> None:
    assert read_weekly_downloads(answer) == expected


def test_repository_can_be_text_or_a_dictionary() -> None:
    assert read_repository_url("https://example.com/a.git") == "https://example.com/a.git"
    assert read_repository_url({"type": "git", "url": "https://example.com/b.git"}) == "https://example.com/b.git"
    assert read_repository_url({"type": "git"}) is None
    assert read_repository_url(None) is None


def test_maintainers_skips_entries_without_a_name() -> None:
    assert read_maintainers([{"name": "a"}, {"email": "x@y.z"}, "text", {"name": ""}]) == ["a"]
    assert read_maintainers(None) is None


def test_the_first_release_has_no_previous_publisher() -> None:
    history = {
        "time": {"created": "2020-01-01T00:00:00.000Z", "1.0.0": "2020-01-01T00:00:00.000Z", "1.1.0": "2020-02-01T00:00:00.000Z"},
        "versions": {"1.0.0": {"_npmUser": {"name": "first"}}, "1.1.0": {"_npmUser": {"name": "second"}}},
    }

    assert build_metadata_from_history("demo", "1.0.0", history, None, NOW).previous_publisher is None
    assert build_metadata_from_history("demo", "1.1.0", history, None, NOW).previous_publisher == "first"
