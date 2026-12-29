# signal_helpers.py: example packages for the signal tests.
# The values are approximate and written down by hand from public package pages and write-ups.
# They are examples, not live data. "fetched_at" is fixed, so the tests give the same answer forever.
from datetime import datetime, timezone

from app.models import PackageMetadata


def day(year: int, month: int, date: int) -> datetime:
    return datetime(year, month, date, tzinfo=timezone.utc)


def lodash_metadata() -> PackageMetadata:
    """A healthy, very popular, long-lived package."""
    return PackageMetadata(
        name="lodash", version="4.17.21", fetched_at=day(2026, 12, 1),
        first_published=day(2012, 4, 23), last_release=day(2021, 2, 20), release_count=114,
        maintainers=["jdalton", "mathias", "bnjmnt4n"], publisher="bnjmnt4n", previous_publisher="bnjmnt4n",
        weekly_downloads=50_000_000, repository_url="https://github.com/lodash/lodash", has_provenance=False,
    )


def flatmap_stream_metadata() -> PackageMetadata:
    """The package slipped into event-stream in 2018: brand new, almost nobody downloads it, no repository."""
    return PackageMetadata(
        name="flatmap-stream", version="0.1.1", fetched_at=day(2018, 11, 20),
        first_published=day(2018, 9, 5), last_release=day(2018, 9, 9), release_count=2,
        maintainers=["right9ctrl"], publisher="right9ctrl", previous_publisher="right9ctrl",
        weekly_downloads=1_900_000,  # it was pulled in by event-stream, so downloads were high even though it was new
        repository_url=None, has_provenance=False,
    )


def event_stream_metadata() -> PackageMetadata:
    """event-stream 3.3.6: a popular package whose publisher changed hands before the bad release."""
    return PackageMetadata(
        name="event-stream", version="3.3.6", fetched_at=day(2018, 11, 20),
        first_published=day(2011, 7, 1), last_release=day(2018, 9, 9), release_count=60,
        maintainers=["dominictarr", "right9ctrl"], publisher="right9ctrl", previous_publisher="dominictarr",
        weekly_downloads=1_900_000, repository_url="https://github.com/dominictarr/event-stream", has_provenance=False,
    )
