# test_package_json_parser.py: checks reading package.json and listing direct dependencies.
import pytest

from app.parsing.errors import DependencyParseError
from app.parsing.package_json_parser import list_direct_dependency_names, parse_package_json


def test_lists_dependencies_and_dev_dependencies_sorted() -> None:
    package_json = parse_package_json(
        '{"dependencies": {"lodash": "^4.17.15"}, "devDependencies": {"jest": "^29.0.0"}}'
    )
    assert list_direct_dependency_names(package_json) == ["jest", "lodash"]


def test_package_json_without_dependencies_gives_empty_list() -> None:
    assert list_direct_dependency_names(parse_package_json('{"name": "demo"}')) == []


def test_invalid_package_json_gives_a_friendly_error() -> None:
    with pytest.raises(DependencyParseError, match="package.json is not valid JSON"):
        parse_package_json("not json")


def test_package_json_that_is_a_list_is_rejected() -> None:
    with pytest.raises(DependencyParseError, match="must contain a JSON object"):
        parse_package_json("[1, 2, 3]")
