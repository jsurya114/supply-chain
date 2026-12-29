# matcher.py: is this package name a look-alike of a popular one?
#
# Analogy: a bank teller who knows the signatures of famous customers. "Jhon Smith" next to a famous "John Smith"
# is suspicious. A different real customer is not. So the teller only raises a flag when the name is very close
# AND the name is not itself a well-known one.
#
# Rules, in order. A name is never flagged if:
#   - it is itself on the popular list (then it IS a popular package; "preact" next to "react" is fine), or
#   - it is shorter than TYPOSQUAT_MIN_NAME_LENGTH letters (too many accidental matches).
# Otherwise it is a look-alike if it is:
#   - "separator": the same as a popular name once - _ . are removed      crossenv  ~ cross-env
#   - "swapped":   two neighbouring letters traded places                 lodahs    ~ lodash
#   - "one_edit":  one letter added, removed or changed                   lodsh     ~ lodash
# If several popular names match, the most popular one is reported.
from dataclasses import dataclass
from typing import Literal

from app import config
from app.typosquat.edit_distance import edit_distance, is_swap_of_neighbours
from app.typosquat.popular_names import START_LENGTH, PopularNames, simple_form

Kind = Literal["separator", "swapped", "one_edit"]


@dataclass(frozen=True)
class Lookalike:
    """A popular package that `name` is suspiciously close to."""

    popular_name: str
    kind: Kind


def find_lookalike(name: str, popular: PopularNames) -> Lookalike | None:
    """The popular package `name` imitates, or None. Examples (with the bundled list):
    "crossenv" -> Lookalike("cross-env", "separator");  "lodahs" -> Lookalike("lodash", "swapped");
    "lodash" -> None (it is popular itself);  "my-company-utils" -> None.
    """
    if len(name) < config.TYPOSQUAT_MIN_NAME_LENGTH or name in popular.rank:
        return None

    matches: list[tuple[int, Lookalike]] = []  # (how popular the target is, the match)

    for target in popular.by_simple_form.get(simple_form(name), []):
        matches.append((popular.rank[target], Lookalike(target, "separator")))

    # Candidates for "one letter off": names sharing the first two letters, or the last two (see popular_names.py).
    candidates = set(popular.by_start.get(name[:START_LENGTH], [])) | set(popular.by_end.get(name[-START_LENGTH:], []))
    for target in candidates:
        if len(target) < config.TYPOSQUAT_MIN_NAME_LENGTH:
            continue
        if edit_distance(name, target, config.TYPOSQUAT_MAX_EDITS) > config.TYPOSQUAT_MAX_EDITS:
            continue
        if simple_form(target) == simple_form(name):
            kind: Kind = "separator"
        elif is_swap_of_neighbours(name, target):
            kind = "swapped"
        else:
            kind = "one_edit"
        matches.append((popular.rank[target], Lookalike(target, kind)))

    return min(matches, key=lambda match: match[0])[1] if matches else None
