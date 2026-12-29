# typosquat.py: the typosquatting signal (category "typosquat"). Signs up with the checkpoint in registry.py.
# Needs no network: it only compares the package NAME with the bundled popular-names list.
# A flag is a risk estimate, not proof: new packages can legitimately have similar names.
#
# LIMITS (on purpose, to keep false alarms low): look-alikes more than one letter away, and scope tricks (an unscoped
# copy of a scoped name), are NOT detected. Names shorter than 5 letters are not compared. Only names on the bundled
# popular list can be imitated as far as we know.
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
    """A real package that many people download is not a squat. Unknown downloads change nothing (never hide a flag)."""
    if weekly_downloads is None:
        return 1.0
    if weekly_downloads >= config.TYPOSQUAT_SKIP_DOWNLOADS:
        return 0.0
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
    if points <= 0:
        return []
    return [SignalFlag("typosquat_lookalike_name", points, describe(metadata.name, match.popular_name, match.kind))]
