# edit_distance.py: how many small typing mistakes separate two names?
#
# Analogy: counting the keystrokes needed to turn one word into another. One change is any of:
#   - change one letter     lodash -> lodazh
#   - add one letter        lodash -> lodassh
#   - remove one letter     lodash -> lodsh
#   - swap two NEIGHBOURING letters   lodash -> lodahs   (a very common real typo, so it counts as ONE change)
# This is the "optimal string alignment" distance, a small step up from the classic Levenshtein distance.


def edit_distance(first: str, second: str, limit: int) -> int:
    """The number of changes needed to turn `first` into `second`, or `limit + 1` if it is more than `limit`.

    We only care about "close or not", so we stop as soon as it is clear the answer is above the limit.
    Examples: edit_distance("lodash", "lodash", 1) -> 0      edit_distance("lodahs", "lodash", 1) -> 1 (swap)
              edit_distance("lodsh", "lodash", 1) -> 1       edit_distance("react", "angular", 1) -> 2 (= limit + 1)
    """
    # Cheap pre-filter 1: names whose lengths differ by more than the limit can never be that close.
    if abs(len(first) - len(second)) > limit:
        return limit + 1

    # Cheap pre-filter 2: the letters both names start and end with cannot be part of any difference. Remove them.
    start = 0
    while start < min(len(first), len(second)) and first[start] == second[start]:
        start += 1
    end = 0
    while end < min(len(first), len(second)) - start and first[-1 - end] == second[-1 - end]:
        end += 1
    first = first[start : len(first) - end]
    second = second[start : len(second) - end]

    if not first or not second:
        return min(len(first) + len(second), limit + 1)

    # The real work, on the few letters that are left: a table of "changes needed for the first i and j letters".
    two_rows_ago: list[int] = []
    previous = list(range(len(second) + 1))
    for i, letter in enumerate(first, start=1):
        current = [i] + [0] * len(second)
        for j, other in enumerate(second, start=1):
            cost = 0 if letter == other else 1
            best = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)  # remove, add, change
            if i > 1 and j > 1 and letter == second[j - 2] and first[i - 2] == other:
                best = min(best, two_rows_ago[j - 2] + 1)                              # swap two neighbours
            current[j] = best
        if min(current) > limit:
            return limit + 1  # every path is already too expensive
        two_rows_ago, previous = previous, current
    return min(previous[-1], limit + 1)


def is_swap_of_neighbours(first: str, second: str) -> bool:
    """True if the names are equal except that two neighbouring letters trade places. "lodahs" / "lodash" -> True."""
    if len(first) != len(second) or first == second:
        return False
    position = next(index for index in range(len(first)) if first[index] != second[index])
    return (
        position + 1 < len(first)
        and first[position] == second[position + 1]
        and first[position + 1] == second[position]
        and first[position + 2 :] == second[position + 2 :]
    )
