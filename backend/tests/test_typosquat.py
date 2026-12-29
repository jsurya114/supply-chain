# test_typosquat.py: Phase 2, Step 4. Look-alike package names. Offline: it only compares names with the bundled list.
import json
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import config
from app.models import PackageMetadata
from app.parsing.dependency_resolver import resolve_dependencies
from app.signals import run_signals
from app.signals.typosquat import download_factor, lookalike_name
from app.typosquat import find_lookalike, load_popular_names
from app.typosquat.edit_distance import edit_distance, is_swap_of_neighbours
from app.typosquat.popular_names import POPULAR_NAMES_FILE, build_popular_names, simple_form

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)
SMALL_LIST = build_popular_names(["lodash", "cross-env", "react", "react-dom", "request", "express", "ab", "chalk"], "test list")


def card(name: str, weekly_downloads: int | None = None) -> PackageMetadata:
    return PackageMetadata(name=name, version="1.0.0", fetched_at=NOW, weekly_downloads=weekly_downloads)


# ---------- the edit-distance function ----------

@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("lodash", "lodash", 0),
        ("lodash", "lodazh", 1),   # one letter changed
        ("lodash", "lodassh", 1),  # one letter added
        ("lodash", "lodsh", 1),    # one letter removed
        ("lodash", "lodahs", 1),   # two neighbours swapped counts as ONE change
        ("lodash", "ldoahs", 2),   # two separate swaps
        ("react", "angular", 2),   # too different: reported as limit + 1
        ("", "abc", 2), ("abc", "", 2), ("", "", 0),
        ("ab", "ba", 1),
    ],
)
def test_edit_distance_with_a_limit_of_one(first: str, second: str, expected: int) -> None:
    assert edit_distance(first, second, 1) == expected
    assert edit_distance(second, first, 1) == expected  # the same either way round


def test_a_bigger_limit_gives_the_real_distance() -> None:
    assert edit_distance("kitten", "sitting", 5) == 3
    assert edit_distance("kitten", "sitting", 2) == 3  # cut off: limit + 1


def test_names_whose_lengths_differ_too_much_are_rejected_without_any_work() -> None:
    assert edit_distance("a", "abcdef", 1) == 2


@pytest.mark.parametrize(
    "first, second, expected",
    [("lodahs", "lodash", True), ("reqeust", "request", True), ("ab", "ba", True), ("lodash", "lodash", False),
     ("lodazh", "lodash", False), ("lodsh", "lodash", False), ("abcd", "badc", False), ("abc", "abcd", False)],
)
def test_swapped_neighbours(first: str, second: str, expected: bool) -> None:
    assert is_swap_of_neighbours(first, second) is expected


# ---------- the rules ----------

@pytest.mark.parametrize(
    "name, target, kind",
    [
        ("lodahs", "lodash", "swapped"),
        ("reqeust", "request", "swapped"),
        ("lodsh1", None, None),                  # two changes away: not flagged
        ("expresss", "express", "one_edit"),     # added letter
        ("expess", "express", "one_edit"),       # removed letter
        ("exprass", "express", "one_edit"),      # changed letter
        ("crossenv", "cross-env", "separator"),
        ("cross_env", "cross-env", "separator"),
        ("cross.env", "cross-env", "separator"),
        ("reactdom", "react-dom", "separator"),
        ("react-domm", "react-dom", "one_edit"),
    ],
)
def test_lookalikes_are_found(name: str, target: str | None, kind: str | None) -> None:
    match = find_lookalike(name, SMALL_LIST)

    assert (match.popular_name, match.kind) == (target, kind) if target else match is None


@pytest.mark.parametrize("name", ["lodash", "react", "react-dom", "cross-env", "chalk"])
def test_a_name_that_is_itself_popular_is_never_flagged(name: str) -> None:
    assert find_lookalike(name, SMALL_LIST) is None


def test_two_popular_names_next_to_each_other_do_not_flag_each_other() -> None:
    both = build_popular_names(["react", "recat"], "test list")  # pretend both are popular

    assert find_lookalike("recat", both) is None and find_lookalike("react", both) is None


def test_short_names_are_never_compared() -> None:
    assert find_lookalike("ab", SMALL_LIST) is None
    assert find_lookalike("abb", SMALL_LIST) is None and find_lookalike("chal", SMALL_LIST) is None  # 4 letters: below the minimum


def test_a_short_popular_name_is_not_a_target() -> None:
    assert find_lookalike("abxyz", build_popular_names(["abxy"], "t")) is None  # target shorter than the minimum


def test_unrelated_names_are_not_flagged() -> None:
    for name in ["my-company-utils", "acme-billing", "lodash-es", "react-router", "express-session", "@acme/lodash"]:
        assert find_lookalike(name, SMALL_LIST) is None, name


def test_a_scoped_name_one_letter_off_a_scoped_popular_name_is_found() -> None:
    scoped = build_popular_names(["@types/node", "@babel/core"], "test list")

    assert find_lookalike("@type/node", scoped).popular_name == "@types/node"
    assert find_lookalike("@babel/cor", scoped).popular_name == "@babel/core"  # one letter removed


def test_the_most_popular_target_is_reported_when_several_match() -> None:
    names = build_popular_names(["reacts", "react"], "test list")  # "reacts" is more popular here

    assert find_lookalike("reactz", names).popular_name == "reacts"


def test_simple_form_removes_separators_only() -> None:
    assert simple_form("cross-env") == "crossenv" and simple_form("socket.io") == "socketio" and simple_form("a_b") == "ab"


# ---------- the bundled list ----------

def test_the_bundled_list_loads_and_has_a_notice() -> None:
    popular = load_popular_names()
    notice = json.loads(POPULAR_NAMES_FILE.read_text())["notice"]

    assert popular.count == notice["count"] > 20_000
    assert "lodash" in popular.rank and "react" in popular.rank
    for key in ("source", "crawled_via", "downloaded_on", "license", "count"):
        assert notice[key]
    assert "CC BY-SA 4.0" in notice["license"] and "not an explicit statement" in notice["license"]


def test_every_name_in_the_bundled_list_is_a_valid_package_name_and_there_are_no_repeats() -> None:
    import re

    names = json.loads(POPULAR_NAMES_FILE.read_text())["names"]

    assert len(names) == len(set(names))
    assert all(re.fullmatch(config.PACKAGE_NAME_REGEX, name) for name in names)


@pytest.mark.parametrize("name, target", [("crossenv", "cross-env"), ("babelcli", "babel-cli"), ("lodahs", "lodash"), ("reqeust", "request")])
def test_known_typosquats_are_flagged_against_the_real_list(name: str, target: str) -> None:
    flags = lookalike_name(card(name))

    assert len(flags) == 1 and flags[0].signal_id == "typosquat_lookalike_name"
    assert target in flags[0].reason and name in flags[0].reason
    assert 0 < flags[0].points <= 1


@pytest.mark.parametrize("lockfile", ["frontend/package-lock.json", "sample-project/package-lock.json"])
def test_no_package_of_our_own_real_lockfiles_is_flagged(lockfile: str) -> None:
    """The false-positive check: 116 frontend packages and 60 sample-project packages, with downloads unknown
    (the worst case, since known downloads can only remove flags)."""
    packages = resolve_dependencies(lockfile_text=(ROOT / lockfile).read_text()).packages

    assert len(packages) > 50
    assert [package.name for package in packages if lookalike_name(card(package.name))] == []


def test_well_known_near_names_are_not_flagged() -> None:
    for name in ["lodash-es", "react-dom", "preact", "react-is", "debug", "chalk", "commander", "uuid", "express", "request-promise", "cross-spawn"]:
        assert lookalike_name(card(name)) == [], name


# ---------- the signal ----------

def test_the_signal_is_registered_in_the_typosquat_category_and_runs_through_the_checkpoint() -> None:
    from app.signals import registry

    assert registry.category_of("typosquat_lookalike_name") == "typosquat"
    flags = run_signals(card("lodahs"))
    assert [flag.signal_id for flag in flags if flag.signal_id == "typosquat_lookalike_name"] == ["typosquat_lookalike_name"]


def test_points_depend_on_the_kind_of_match() -> None:
    assert lookalike_name(card("lodahs"))[0].points == config.TYPOSQUAT_POINTS_SWAPPED
    assert lookalike_name(card("expresss"))[0].points == config.TYPOSQUAT_POINTS_ONE_EDIT
    assert lookalike_name(card("crossenv"))[0].points == config.TYPOSQUAT_POINTS_SEPARATOR


def test_many_weekly_downloads_cut_the_points_but_never_remove_the_flag() -> None:
    high = lookalike_name(card("lodahs", weekly_downloads=config.TYPOSQUAT_HIGH_DOWNLOADS))
    assert high[0].points == pytest.approx(config.TYPOSQUAT_POINTS_SWAPPED * config.TYPOSQUAT_HIGH_FACTOR)
    assert lookalike_name(card("lodahs", weekly_downloads=10**12))[0].points > 0  # even an absurd (faked) count
    reduced = lookalike_name(card("lodahs", weekly_downloads=config.TYPOSQUAT_REDUCE_DOWNLOADS))[0].points
    assert reduced == pytest.approx(config.TYPOSQUAT_POINTS_SWAPPED * config.TYPOSQUAT_REDUCED_FACTOR)
    assert lookalike_name(card("lodahs", weekly_downloads=12))[0].points == config.TYPOSQUAT_POINTS_SWAPPED


def test_the_reason_shows_the_download_count_only_when_known() -> None:
    assert "1,234,567 downloads a week" in lookalike_name(card("lodahs", weekly_downloads=1_234_567))[0].reason
    assert "downloads" not in lookalike_name(card("lodahs", None))[0].reason


def test_unknown_downloads_neither_raise_nor_hide_a_flag() -> None:
    assert download_factor(None) == 1.0
    assert lookalike_name(card("lodahs", None))[0].points == config.TYPOSQUAT_POINTS_SWAPPED


def test_a_package_with_no_registry_data_is_still_checked_by_name() -> None:
    """The registry being down must not switch this signal off: it needs only the name."""
    blank = replace(card("crossenv"), first_published=None, maintainers=None, publisher=None, weekly_downloads=None)

    assert len(lookalike_name(blank)) == 1


# ---------- speed ----------

def test_a_500_package_scan_is_fast_enough() -> None:
    """Measured at about 0.1 s on a laptop; the bound is loose so slow machines do not fail it."""
    popular = load_popular_names()
    names = [f"acme-{word}-{number}" for number in range(250) for word in ("billing", "portal")]  # none are popular

    started = time.perf_counter()
    for name in names:
        find_lookalike(name, popular)
    seconds = time.perf_counter() - started

    assert seconds < 3.0, f"{seconds:.2f}s"
