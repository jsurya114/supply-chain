# test_versions.py: version comparison must follow semver, not text order.
from app.vulnerabilities.versions import version_sort_key


def test_numbers_compare_as_numbers_not_text() -> None:
    assert version_sort_key("4.17.9") < version_sort_key("4.17.21")
    assert version_sort_key("1.9.0") < version_sort_key("1.10.0")


def test_prerelease_is_older_than_the_release() -> None:
    assert version_sort_key("1.0.0-beta.2") < version_sort_key("1.0.0")
    assert version_sort_key("1.0.0-beta.2") < version_sort_key("1.0.0-beta.10")
    assert version_sort_key("1.0.0-alpha") < version_sort_key("1.0.0-beta")


def test_short_versions_and_build_metadata_are_understood() -> None:
    assert version_sort_key("0") == version_sort_key("0.0.0")
    assert version_sort_key("1.2.3+build5") == version_sort_key("1.2.3")


def test_unreadable_version_gives_none() -> None:
    assert version_sort_key("latest") is None
