# typosquat.py: the typosquatting signal (category "typosquat"). Signs up with the checkpoint in registry.py.
# Needs no network: it only compares the package NAME with the bundled popular-names list.
# A flag is a risk estimate, not proof: new packages can legitimately have similar names.
#
# LIMITS (on purpose, to keep false alarms low): look-alikes more than one letter away, and scope tricks (an unscoped
# copy of a scoped name), are NOT detected. Names shorter than 5 letters are not compared. Only names on the bundled
# popular list can be imitated as far as we know. Many downloads only cut the points (never to zero): counts can be faked.
from app import config
from app.models import PackageMetadata, SignalFlag
from app.signals.registry import register_signal
from app.typosquat import find_lookalike, load_popular_names

POINTS_BY_KIND = {
    "swapped": config.TYPOSQUAT_POINTS_SWAPPED,
    "one_edit": config.TYPOSQUAT_POINTS_ONE_EDIT,
    "separator": config.TYPOSQUAT_POINTS_SEPARATOR,
}


def download_factor(weekly_downloads: int | None) -> float:
    """Many downloads make a squat less likely, but never impossible: counts can be faked, so the factor is never 0.
    Unknown downloads change nothing (never hide a flag)."""
    if weekly_downloads is None:
        return 1.0
    if weekly_downloads >= config.TYPOSQUAT_HIGH_DOWNLOADS:
        return config.TYPOSQUAT_HIGH_FACTOR
    if weekly_downloads >= config.TYPOSQUAT_REDUCE_DOWNLOADS:
        return config.TYPOSQUAT_REDUCED_FACTOR
    return 1.0


def describe(name: str, popular_name: str, kind: str) -> str:
    if kind == "swapped":
        return f"Name '{name}' is the popular package '{popular_name}' with two neighbouring letters swapped."
    if kind == "separator":
        return f"Name '{name}' is the same as the popular package '{popular_name}' apart from dashes, dots or underscores."
    return f"Name '{name}' is one letter away from the popular package '{popular_name}'."


@register_signal("typosquat_lookalike_name", category="typosquat")
def lookalike_name(metadata: PackageMetadata) -> list[SignalFlag]:
    """Flag a package whose name imitates a popular package.

    Example: lookalike_name(<PackageMetadata name="lodahs">) -> [SignalFlag("typosquat_lookalike_name", 0.9, "Name 'lodahs' ...")]
    """
    match = find_lookalike(metadata.name, load_popular_names())
    if match is None:
        return []
    points = POINTS_BY_KIND[match.kind] * download_factor(metadata.weekly_downloads)
    reason = describe(metadata.name, match.popular_name, match.kind)
    if metadata.weekly_downloads is not None:
        reason += f" It has {metadata.weekly_downloads:,} downloads a week (download counts can be faked)."
    return [SignalFlag("typosquat_lookalike_name", points, reason)]
