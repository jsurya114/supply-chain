# typosquat: spotting package names that imitate popular ones (Phase 2, Step 4).
#   edit_distance.py  how many typing mistakes separate two names (swapped neighbours count as one)
#   popular_names.py  loads the bundled popular-names list (app/data/popular_packages.json) and builds look-up tables
#   matcher.py        find_lookalike(): the rules that decide whether a name imitates a popular one
# The signal that uses it is app/signals/typosquat.py.
from app.typosquat.matcher import Lookalike, find_lookalike
from app.typosquat.popular_names import PopularNames, load_popular_names

__all__ = ["Lookalike", "PopularNames", "find_lookalike", "load_popular_names"]
