# popular_names.py: loads the bundled list of popular npm package names (app/data/popular_packages.json)
# and builds small look-up tables so a name can be compared with the list quickly.
#
# The file is DATA, not code: it has its own notice and license (see its "notice" block and the README "Data sources").
# Refresh it with scripts/refresh_popular_packages.py.
import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path

POPULAR_NAMES_FILE = Path(__file__).resolve().parents[1] / "data" / "popular_packages.json"
SEPARATORS = "-_."
START_LENGTH = 2  # how many letters at the start / end are used to find candidates (see matcher.py)


@dataclass(frozen=True)
class PopularNames:
    """The popular names plus three look-up tables built once.

    rank: name -> position in the list (0 = most popular). Also answers "is this name popular?".
    by_simple_form: the name without - _ .  ->  popular names that look like that ("crossenv" -> ["cross-env"]).
    by_start / by_end: first / last two letters -> popular names. One typing mistake can never touch both the
        first two and the last two letters of a name of 5+ letters, so one of them still matches, and that
        shrinks the comparison from 23,000 names to a few hundred.
    """

    rank: dict[str, int]
    by_simple_form: dict[str, list[str]]
    by_start: dict[str, list[str]]
    by_end: dict[str, list[str]]
    source: str
    count: int


def simple_form(name: str) -> str:
    """The name without separators. "cross-env" -> "crossenv", "socket.io" -> "socketio"."""
    return name.translate({ord(separator): None for separator in SEPARATORS})


def build_popular_names(names: list[str], source: str) -> PopularNames:
    by_simple_form: dict[str, list[str]] = {}
    by_start: dict[str, list[str]] = {}
    by_end: dict[str, list[str]] = {}
    for name in names:  # the list is most popular first, so every bucket is too
        by_simple_form.setdefault(simple_form(name), []).append(name)
        by_start.setdefault(name[:START_LENGTH], []).append(name)
        by_end.setdefault(name[-START_LENGTH:], []).append(name)
    return PopularNames(
        rank={name: position for position, name in enumerate(names)},
        by_simple_form=by_simple_form,
        by_start=by_start,
        by_end=by_end,
        source=source,
        count=len(names),
    )


@cache
def load_popular_names() -> PopularNames:
    """Load the bundled list once per process. Raises if the file is missing or not shaped as expected."""
    document = json.loads(POPULAR_NAMES_FILE.read_text())
    names = document["names"]
    if not isinstance(names, list) or not names or not all(isinstance(name, str) and name for name in names):
        raise ValueError(f"{POPULAR_NAMES_FILE.name} does not contain a list of names.")
    return build_popular_names(names, str(document["notice"]["source"]))
