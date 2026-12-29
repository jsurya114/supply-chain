# test_package_health_signals.py: Phase 2, Step 5. The package-health signals. Offline: they only read the metadata card.
# The recorded-cards tests use REAL registry data of our own 116 frontend and 60 sample-project packages.
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from app import config
from app.models import PackageMetadata
from app.npm_registry.metadata_parser import build_metadata_from_history
from app.signals import registry, run_signals
from app.signals.health import (
    abandoned, age_in_days, low_downloads, minor_signs, new_package, publisher_changed, weak_facts,
)
from tests.card_fixture import load_recorded_cards
from tests.registry_helpers import load_fixture
from tests.signal_helpers import day, event_stream_metadata, flatmap_stream_metadata, lodash_metadata

NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)


def settled(**changes) -> PackageMetadata:
    """A calm, ordinary package: old, used, steady publisher, repository, provenance, several maintainers. Change one thing at a time."""
    base = PackageMetadata(
        name="demo", version="1.0.0", fetched_at=NOW,
        first_published=NOW - timedelta(days=2000), last_release=NOW - timedelta(days=100), release_count=30,
        maintainers=["ann", "bob"], publisher="ann", previous_publisher="ann",
        weekly_downloads=500_000, repository_url="https://github.com/x/demo", has_provenance=True,
    )
    return replace(base, **changes)


def health_ids(metadata: PackageMetadata) -> list[str]:
    return [flag.signal_id for flag in run_signals(metadata) if flag.signal_id.startswith("health_")]


def test_a_calm_package_has_no_health_flags() -> None:
    assert health_ids(settled()) == []


# ---------- brand-new ----------

def test_a_brand_new_package_is_flagged_only_under_the_day_limit() -> None:
    limit = config.HEALTH_NEW_PACKAGE_DAYS
    assert new_package(settled(first_published=NOW - timedelta(days=limit - 1)))[0].points == config.HEALTH_POINTS_NEW_PACKAGE
    assert new_package(settled(first_published=NOW - timedelta(days=limit))) == []
    assert "3 days ago" in new_package(settled(first_published=NOW - timedelta(days=3)))[0].reason


def test_unknown_or_future_dates_never_make_a_package_new() -> None:
    assert new_package(settled(first_published=None)) == []
    assert new_package(settled(fetched_at=None)) == []
    assert new_package(settled(first_published=NOW + timedelta(days=5))) == []  # a date in the future is unknown, not "new"
    assert age_in_days(NOW + timedelta(days=1), settled()) is None


# ---------- publisher changed ----------

def test_event_stream_publisher_change_is_flagged() -> None:
    flags = publisher_changed(event_stream_metadata())

    assert len(flags) == 1 and flags[0].points == config.HEALTH_POINTS_PUBLISHER_CHANGED
    assert "right9ctrl" in flags[0].reason and "dominictarr" in flags[0].reason
    assert flags[0].reason == (
        "Published by right9ctrl; the previous version was published by dominictarr. "
        "Maintainers sometimes hand over a package, so check this is expected."
    )  # neutral: information to check, not an accusation
    assert "health_publisher_changed" in health_ids(event_stream_metadata())


def test_the_same_publisher_in_another_spelling_is_not_a_change() -> None:
    assert publisher_changed(settled(publisher="Ann", previous_publisher="ann")) == []


@pytest.mark.parametrize("now, before", [("GitHub Actions", "ann"), ("ann", "GitHub Actions"), ("github actions", "ann")])
def test_a_ci_publisher_on_either_side_is_normal(now: str, before: str) -> None:
    assert publisher_changed(settled(publisher=now, previous_publisher=before)) == []


@pytest.mark.parametrize("now, before", [(None, "ann"), ("ann", None), (None, None), ("", "ann")])
def test_an_unknown_publisher_never_raises_the_flag(now: str | None, before: str | None) -> None:
    assert publisher_changed(settled(publisher=now, previous_publisher=before)) == []


# ---------- low downloads and abandoned ----------

def test_very_low_downloads_are_flagged_for_an_established_package() -> None:
    limit = config.HEALTH_LOW_DOWNLOADS
    assert low_downloads(settled(weekly_downloads=limit - 1))[0].points == config.HEALTH_POINTS_LOW_DOWNLOADS
    assert low_downloads(settled(weekly_downloads=limit)) == []
    assert low_downloads(settled(weekly_downloads=0))  # zero is a known number: nobody downloads it


def test_a_new_package_is_not_blamed_for_having_few_downloads() -> None:
    assert low_downloads(settled(first_published=NOW - timedelta(days=5), weekly_downloads=3)) == []


def test_unknown_downloads_or_unknown_age_never_raise_the_low_downloads_flag() -> None:
    assert low_downloads(settled(weekly_downloads=None)) == []
    assert low_downloads(settled(first_published=None, weekly_downloads=3)) == []  # cannot tell a new package from an old one


def test_an_abandoned_package_needs_an_old_release_and_known_few_downloads() -> None:
    old = NOW - timedelta(days=config.HEALTH_ABANDONED_DAYS + 1)
    assert abandoned(settled(last_release=old, weekly_downloads=300))[0].points == config.HEALTH_POINTS_ABANDONED
    assert abandoned(settled(last_release=NOW - timedelta(days=config.HEALTH_ABANDONED_DAYS), weekly_downloads=300)) == []
    assert abandoned(settled(last_release=old, weekly_downloads=config.HEALTH_ABANDONED_MAX_DOWNLOADS)) == []  # still widely used
    assert abandoned(settled(last_release=old, weekly_downloads=None)) == []  # unknown downloads: no flag
    assert abandoned(settled(last_release=None, weekly_downloads=300)) == []


def test_a_quiet_old_package_is_not_counted_twice() -> None:
    """Under the low-downloads line, only "low downloads" speaks; "abandoned" covers the range above it."""
    old = NOW - timedelta(days=1500)
    very_quiet = settled(last_release=old, weekly_downloads=5)

    assert [flag.signal_id for flag in low_downloads(very_quiet) + abandoned(very_quiet)] == ["health_low_downloads"]
    assert [flag.signal_id for flag in low_downloads(settled(last_release=old, weekly_downloads=300)) + abandoned(settled(last_release=old, weekly_downloads=300))] == ["health_abandoned"]


# ---------- weak facts ----------

def test_weak_facts_alone_give_nothing() -> None:
    """True for lodash and many honest packages: one maintainer, no provenance."""
    assert minor_signs(settled(maintainers=["ann"], has_provenance=False, repository_url=None)) == []
    assert health_ids(settled(maintainers=["ann"], has_provenance=False, repository_url=None)) == []


def test_weak_facts_are_added_next_to_a_strong_fact_five_points_each() -> None:
    card = settled(first_published=NOW - timedelta(days=3), maintainers=["ann"], has_provenance=False, repository_url=None)

    flags = minor_signs(card)

    assert len(flags) == 1 and flags[0].points == pytest.approx(3 * config.HEALTH_POINTS_PER_WEAK_FACT)
    assert "only one maintainer" in flags[0].reason and "no repository link" in flags[0].reason and "no provenance" in flags[0].reason


def test_no_repository_is_judged_only_when_the_version_document_was_read() -> None:
    assert weak_facts(settled(repository_url=None, has_provenance=None)) == []  # unknown: the document may not have been read
    assert weak_facts(settled(repository_url=None, has_provenance=True)) == ["no repository link"]


def test_unknown_maintainers_and_provenance_are_not_weak_facts() -> None:
    assert weak_facts(settled(maintainers=None, has_provenance=None)) == []
    assert weak_facts(settled(maintainers=[])) == []


def test_the_strongest_possible_health_result_stays_small() -> None:
    """Even a brand-new package with a changed publisher and every weak fact adds only a few points of the 100."""
    worst = settled(first_published=NOW - timedelta(days=2), publisher="mallory", previous_publisher="ann",
                    maintainers=["mallory"], repository_url=None, has_provenance=False)

    total = sum(flag.points for flag in run_signals(worst) if flag.signal_id.startswith("health_"))

    assert total == pytest.approx(0.30 + 0.35 + 0.15)
    assert total * 100 * 0.15 <= 12  # the Step 7 health weight is 0.15: at most 12 of 100 points, never "malicious" alone


# ---------- unknown data ----------

def test_a_blank_card_gives_no_health_flags() -> None:
    """The registry was down: nothing is known, nothing is flagged (the scan reports it as unavailable instead)."""
    assert health_ids(PackageMetadata(name="demo", version="1.0.0", fetched_at=NOW)) == []


def test_a_partial_card_loses_the_history_flags_but_keeps_the_rest() -> None:
    """History too big to read: first release, last release, maintainers and previous publisher are unknown."""
    card = settled(first_published=None, last_release=None, maintainers=None, previous_publisher=None,
                   release_count=None, partial=True, weekly_downloads=3)

    assert health_ids(card) == []  # the age is unknown, so even 3 downloads a week is not blamed


# ---------- real and hand-built packages ----------

def test_lodash_gets_no_health_flags() -> None:
    assert health_ids(lodash_metadata()) == []


def test_flatmap_stream_is_not_caught_by_health_signals_and_that_is_honest() -> None:
    """In Nov 2018 it was 76 days old with 1.9M downloads from event-stream: nothing here is abnormal. It is caught by its MAL- report."""
    assert health_ids(flatmap_stream_metadata()) == []


def test_recorded_lodash_history_gives_no_health_flags() -> None:
    history = load_fixture("lodash.json")
    card = build_metadata_from_history("lodash", "4.17.21", history, 50_000_000, datetime(2026, 12, 1, tzinfo=timezone.utc))

    assert card.first_published is not None
    assert health_ids(card) == []


def test_the_signals_are_registered_in_the_health_category() -> None:
    for signal_id in ("health_new_package", "health_publisher_changed", "health_low_downloads", "health_abandoned", "health_minor_signs"):
        assert registry.category_of(signal_id) == "health"


# ---------- the zero-flag check on our own 176 real packages ----------

def test_the_recorded_cards_are_the_116_frontend_and_60_sample_packages() -> None:
    cards = load_recorded_cards()

    assert len(cards) == 176
    assert all(card.weekly_downloads is not None for card in cards.values())  # a fixture with unknown counts would test less
    assert sum(card.partial for card in cards.values()) == 4  # vite, playwright, playwright-core, es-toolkit: history too big


def test_only_one_of_the_176_real_packages_has_an_install_script() -> None:
    """Honest about the strength of the zero-flag test for install scripts: it has only fsevents ("node-gyp rebuild") to look at."""
    with_scripts = {key: card.install_scripts for key, card in load_recorded_cards().items() if card.install_scripts}

    assert with_scripts == {"fsevents@2.3.3": {"install": "node-gyp rebuild"}}


def test_install_script_typosquat_and_most_health_signals_flag_none_of_our_176_real_packages() -> None:
    flagged = {}
    for key, card in load_recorded_cards().items():
        ids = [flag.signal_id for flag in run_signals(card) if flag.signal_id != "health_publisher_changed" and flag.signal_id != "health_minor_signs"]
        if ids:
            flagged[key] = ids

    assert flagged == {}


def test_publisher_change_flags_exactly_three_real_honest_packages() -> None:
    """KNOWN LIMIT, recorded honestly: these three are real maintainer handovers, not attacks. The signal cannot tell a
    handover from a takeover from the card alone, so it flags both with a small flag (0.35 -> about 5 of 100 points).
    If a refreshed fixture changes this list, look at each package before changing this test."""
    flagged = sorted(key for key, card in load_recorded_cards().items() if publisher_changed(card))

    assert flagged == ["destroy@1.0.4", "redux@5.0.1", "toidentifier@1.0.0"]
