# test_lookup_cache.py: the cache remembers answers, then forgets them when they get old.
from app.vulnerabilities.cache import LookupCache


def test_remembers_and_returns_a_value() -> None:
    cache = LookupCache()
    cache.set(("osv_ids", "lodash", "4.17.15"), ["GHSA-35jh-r3h4-6jhm"])
    assert cache.get(("osv_ids", "lodash", "4.17.15")) == ["GHSA-35jh-r3h4-6jhm"]


def test_unknown_key_gives_none() -> None:
    assert LookupCache().get(("osv_ids", "nope", "1.0.0")) is None


def test_an_empty_answer_is_remembered_too() -> None:
    # "no vulnerabilities" ([]) is a real answer; it must not look like "never asked".
    cache = LookupCache()
    cache.set(("osv_ids", "express", "4.17.1"), [])
    assert cache.get(("osv_ids", "express", "4.17.1")) == []


def test_old_answers_expire() -> None:
    current_time = [0.0]
    cache = LookupCache(ttl_seconds=100, clock=lambda: current_time[0])
    cache.set(("k",), "value")
    current_time[0] = 99
    assert cache.get(("k",)) == "value"
    current_time[0] = 101
    assert cache.get(("k",)) is None
