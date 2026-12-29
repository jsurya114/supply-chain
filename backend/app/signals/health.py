# health.py: signals about how "settled" a package looks (category "health"). Sign up with the checkpoint in registry.py.
# They need no network: they only read the metadata card filled in by the registry lookup (Step 2).
#
# The idea: real packages usually have history, users and a steady publisher; a package made to attack often has none.
# But MANY honest packages are small, quiet or run by one person, so every flag here is small, and:
#   - an unknown field (None) never raises a flag: "we could not find out" is not "bad";
#   - the weak facts (one maintainer, no repository, no provenance) never flag alone, only next to a strong fact;
#   - two flags never count the same fact twice (an abandoned package is not also "low downloads").
# A flag is a risk estimate, not proof.
from datetime import datetime

from app import config
from app.models import PackageMetadata, SignalFlag
from app.signals.registry import register_signal


def age_in_days(earlier: datetime | None, metadata: PackageMetadata) -> int | None:
    """Whole days from `earlier` to the card's own "today" (fetched_at). None if either is unknown, or if the
    date lies in the future (a wrong clock or a made-up date is unknown, not new)."""
    if earlier is None or metadata.fetched_at is None:
        return None
    days = (metadata.fetched_at - earlier).days
    return days if days >= 0 else None


# ---------- the four strong facts (each returns a reason, or None when it does not apply or is unknown) ----------

def new_package_reason(metadata: PackageMetadata) -> str | None:
    age = age_in_days(metadata.first_published, metadata)
    if age is not None and age < config.HEALTH_NEW_PACKAGE_DAYS:
        return f"The package was first published only {age} day{'s' if age != 1 else ''} ago."
    return None


def publisher_changed_reason(metadata: PackageMetadata) -> str | None:
    """The publisher of this version differs from the one before. Both must be known; "GitHub Actions" is normal."""
    now, before = metadata.publisher, metadata.previous_publisher
    if not now or not before or now.casefold() == before.casefold():
        return None
    ci_names = {name.casefold() for name in config.CI_PUBLISHER_NAMES}
    if now.casefold() in ci_names or before.casefold() in ci_names:
        return None
    return f"Published by {now}; the previous version was published by {before}. Maintainers sometimes hand over a package, so check this is expected."


def low_downloads_reason(metadata: PackageMetadata) -> str | None:
    """Almost nobody downloads it. New packages always start small, so they are skipped (and unknown age is skipped too)."""
    age = age_in_days(metadata.first_published, metadata)
    downloads = metadata.weekly_downloads
    if downloads is None or age is None or age < config.HEALTH_NEW_PACKAGE_DAYS:
        return None
    if downloads < config.HEALTH_LOW_DOWNLOADS:
        return f"Only {downloads:,} downloads a week."
    return None


def abandoned_reason(metadata: PackageMetadata) -> str | None:
    """No release for about two years and few users. Packages already caught by "low downloads" are left to that flag."""
    age = age_in_days(metadata.last_release, metadata)
    downloads = metadata.weekly_downloads
    if downloads is None or age is None or age <= config.HEALTH_ABANDONED_DAYS:
        return None
    if config.HEALTH_LOW_DOWNLOADS <= downloads < config.HEALTH_ABANDONED_MAX_DOWNLOADS:
        return f"No new release for {age // 365} years and only {downloads:,} downloads a week."
    return None


# ---------- the signals ----------

@register_signal("health_new_package", category="health")
def new_package(metadata: PackageMetadata) -> list[SignalFlag]:
    reason = new_package_reason(metadata)
    return [SignalFlag("health_new_package", config.HEALTH_POINTS_NEW_PACKAGE, reason)] if reason else []


@register_signal("health_publisher_changed", category="health")
def publisher_changed(metadata: PackageMetadata) -> list[SignalFlag]:
    """The event-stream pattern: a new person publishes a popular package's new version."""
    reason = publisher_changed_reason(metadata)
    return [SignalFlag("health_publisher_changed", config.HEALTH_POINTS_PUBLISHER_CHANGED, reason)] if reason else []


@register_signal("health_low_downloads", category="health")
def low_downloads(metadata: PackageMetadata) -> list[SignalFlag]:
    reason = low_downloads_reason(metadata)
    return [SignalFlag("health_low_downloads", config.HEALTH_POINTS_LOW_DOWNLOADS, reason)] if reason else []


@register_signal("health_abandoned", category="health")
def abandoned(metadata: PackageMetadata) -> list[SignalFlag]:
    reason = abandoned_reason(metadata)
    return [SignalFlag("health_abandoned", config.HEALTH_POINTS_ABANDONED, reason)] if reason else []


def weak_facts(metadata: PackageMetadata) -> list[str]:
    """Things that are true for many honest packages. Unknown never counts."""
    facts: list[str] = []
    if metadata.maintainers is not None and len(metadata.maintainers) == 1:
        facts.append("only one maintainer")
    # "No repository" is judged only when the version document was really read (has_provenance is known).
    # Otherwise a missing repository field and an unread document look the same on the card.
    if metadata.has_provenance is not None and not metadata.repository_url:
        facts.append("no repository link")
    if metadata.has_provenance is False:
        facts.append("no provenance (npm cannot prove which build made it)")
    return facts


@register_signal("health_minor_signs", category="health")
def minor_signs(metadata: PackageMetadata) -> list[SignalFlag]:
    """Small extras, added ONLY when a strong fact is already present (alone they describe lodash and many honest packages)."""
    strong = (new_package_reason, publisher_changed_reason, low_downloads_reason, abandoned_reason)
    if not any(reason(metadata) for reason in strong):
        return []
    facts = weak_facts(metadata)
    if not facts:
        return []
    return [SignalFlag("health_minor_signs", config.HEALTH_POINTS_PER_WEAK_FACT * len(facts), "Also: " + ", ".join(facts) + ".")]
