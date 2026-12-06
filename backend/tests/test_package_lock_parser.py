# test_package_lock_parser.py: checks the lockfile parser against a small real-shaped
# lockfile (tests/sample_data/package-lock.json). It has TWO versions of debug and ms,
# which is the tricky case: the parser must pick the right copy for each parent.
from pathlib import Path

import pytest

from app.config import ROOT_NODE_NAME
from app.parsing.errors import DependencyParseError
from app.parsing.package_lock_parser import (
    find_installed_path,
    move_up_one_level,
    parse_package_lock,
)

SAMPLE_LOCKFILE = (Path(__file__).parent / "sample_data" / "package-lock.json").read_text()


def test_lists_every_package_including_transitive_ones() -> None:
    result = parse_package_lock(SAMPLE_LOCKFILE)
    package_keys = [package.key for package in result.packages]
    assert package_keys == [
        "accepts@1.3.7",
        "debug@2.6.9",
        "debug@4.3.1",
        "express@4.17.1",
        "lodash@4.17.15",
        "mime-db@1.44.0",
        "mime-types@2.1.27",
        "ms@2.0.0",
        "ms@2.1.2",
    ]


def test_marks_only_the_projects_own_dependencies_as_direct() -> None:
    result = parse_package_lock(SAMPLE_LOCKFILE)
    direct_keys = {package.key for package in result.packages if package.is_direct}
    # debug@4.3.1 is direct (a devDependency); the nested debug@2.6.9 is NOT,
    # even though both are called "debug".
    assert direct_keys == {"express@4.17.1", "lodash@4.17.15", "debug@4.3.1"}


def test_project_name_is_read_from_the_lockfile() -> None:
    assert parse_package_lock(SAMPLE_LOCKFILE).project_name == "sample-app"


def test_tree_root_lists_direct_dependencies() -> None:
    tree = parse_package_lock(SAMPLE_LOCKFILE).tree
    assert tree[ROOT_NODE_NAME] == ["debug@4.3.1", "express@4.17.1", "lodash@4.17.15"]


def test_tree_picks_the_nested_copy_for_each_parent() -> None:
    tree = parse_package_lock(SAMPLE_LOCKFILE).tree
    assert tree["express@4.17.1"] == ["accepts@1.3.7", "debug@2.6.9"]
    assert tree["debug@2.6.9"] == ["ms@2.0.0"]  # nested copy of ms
    assert tree["debug@4.3.1"] == ["ms@2.1.2"]  # top-level copy of ms


def test_tree_follows_transitive_chain_to_the_leaf() -> None:
    tree = parse_package_lock(SAMPLE_LOCKFILE).tree
    assert tree["accepts@1.3.7"] == ["mime-types@2.1.27"]
    assert tree["mime-types@2.1.27"] == ["mime-db@1.44.0"]
    assert tree["mime-db@1.44.0"] == []


def test_lockfile_with_no_dependencies_gives_empty_result() -> None:
    result = parse_package_lock('{"lockfileVersion": 3, "packages": {"": {"name": "empty"}}}')
    assert result.packages == []
    assert result.tree == {ROOT_NODE_NAME: []}


def test_aliased_package_uses_its_real_name() -> None:
    lockfile = """{"packages": {
        "": {"dependencies": {"my-lodash": "npm:lodash@4.17.21"}},
        "node_modules/my-lodash": {"name": "lodash", "version": "4.17.21"}
    }}"""
    result = parse_package_lock(lockfile)
    assert [package.key for package in result.packages] == ["lodash@4.17.21"]


def test_find_installed_path_walks_up_the_folders() -> None:
    lock_packages = {"node_modules/ms": {}, "node_modules/express/node_modules/ms": {}}
    assert find_installed_path("node_modules/express/node_modules/debug", "ms", lock_packages) == "node_modules/express/node_modules/ms"
    assert find_installed_path("node_modules/debug", "ms", lock_packages) == "node_modules/ms"
    assert find_installed_path("node_modules/debug", "missing", lock_packages) is None


def test_move_up_one_level() -> None:
    assert move_up_one_level("node_modules/express/node_modules/debug") == "node_modules/express"
    assert move_up_one_level("node_modules/@babel/core") == ""


def test_invalid_json_gives_a_friendly_error() -> None:
    with pytest.raises(DependencyParseError, match="not valid JSON"):
        parse_package_lock("{ this is not json")


def test_old_lockfile_version_one_is_rejected_clearly() -> None:
    with pytest.raises(DependencyParseError, match="lockfile version 1"):
        parse_package_lock('{"lockfileVersion": 1, "dependencies": {"lodash": {"version": "4.17.15"}}}')


def test_lockfile_without_packages_section_is_rejected() -> None:
    with pytest.raises(DependencyParseError, match="no \"packages\" section"):
        parse_package_lock('{"name": "x"}')
