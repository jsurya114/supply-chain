# test_dependency_paths.py: "how did this package get in?" using the Step 1 sample lockfile.
from pathlib import Path

from app.parsing.package_lock_parser import parse_package_lock
from app.scoring.dependency_paths import count_dependents, find_shortest_chains

SAMPLE_TREE = parse_package_lock((Path(__file__).parent / "sample_data" / "package-lock.json").read_text()).tree


def test_direct_dependency_chain_is_just_itself() -> None:
    chains = find_shortest_chains(SAMPLE_TREE)
    assert chains["lodash@4.17.15"] == ["lodash@4.17.15"]
    assert chains["debug@4.3.1"] == ["debug@4.3.1"]


def test_transitive_chain_lists_every_parent_in_order() -> None:
    chains = find_shortest_chains(SAMPLE_TREE)
    assert chains["debug@2.6.9"] == ["express@4.17.1", "debug@2.6.9"]
    assert chains["ms@2.0.0"] == ["express@4.17.1", "debug@2.6.9", "ms@2.0.0"]
    assert chains["mime-db@1.44.0"] == ["express@4.17.1", "accepts@1.3.7", "mime-types@2.1.27", "mime-db@1.44.0"]


def test_every_package_gets_a_chain() -> None:
    chains = find_shortest_chains(SAMPLE_TREE)
    assert len(chains) == 9


def test_shortest_route_wins_when_there_are_two() -> None:
    tree = {"(project)": ["a@1", "b@1"], "a@1": ["c@1"], "b@1": ["d@1"], "d@1": ["c@1"], "c@1": []}
    assert find_shortest_chains(tree)["c@1"] == ["a@1", "c@1"]


def test_counts_how_many_packages_need_each_package() -> None:
    tree = {"(project)": ["a@1", "b@1"], "a@1": ["c@1"], "b@1": ["c@1"], "c@1": []}
    dependents = count_dependents(tree)
    assert dependents["c@1"] == 2
    assert "a@1" not in dependents  # the project itself does not count as a dependent
