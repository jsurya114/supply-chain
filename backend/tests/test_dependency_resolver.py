# test_dependency_resolver.py: checks the entry point chooses the right path:
# lockfile if given, npm if only package.json, a friendly error if nothing.
from pathlib import Path

import pytest

from app.parsing import dependency_resolver
from app.parsing.errors import DependencyParseError

SAMPLE_LOCKFILE = (Path(__file__).parent / "sample_data" / "package-lock.json").read_text()


def test_uses_the_lockfile_when_given() -> None:
    result = dependency_resolver.resolve_dependencies(lockfile_text=SAMPLE_LOCKFILE)
    assert len(result.packages) == 9


def test_with_only_package_json_it_generates_a_lockfile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        dependency_resolver, "generate_lockfile_from_package_json", lambda text: SAMPLE_LOCKFILE
    )
    result = dependency_resolver.resolve_dependencies(package_json_text='{"name": "sample-app"}')
    assert len(result.packages) == 9


def test_lockfile_wins_over_npm_when_both_are_given(monkeypatch: pytest.MonkeyPatch) -> None:
    def npm_must_not_run(text: str) -> str:
        raise AssertionError("npm should not run when a lockfile is provided")

    monkeypatch.setattr(dependency_resolver, "generate_lockfile_from_package_json", npm_must_not_run)
    result = dependency_resolver.resolve_dependencies(package_json_text="{}", lockfile_text=SAMPLE_LOCKFILE)
    assert len(result.packages) == 9


def test_no_input_gives_a_friendly_error() -> None:
    with pytest.raises(DependencyParseError, match="provide a package.json or a package-lock.json"):
        dependency_resolver.resolve_dependencies()


def test_bad_package_json_is_rejected_before_npm_runs() -> None:
    with pytest.raises(DependencyParseError, match="package.json is not valid JSON"):
        dependency_resolver.resolve_dependencies(package_json_text="oops")


@pytest.mark.parametrize(
    "package_json_text, expected_name",
    [
        ('{"name": "my-shop"}', "my-shop"),
        ("{}", "package.json"),
        ('{"name": "   "}', "package.json"),
        ('{"name": 42}', "package.json"),
    ],
)
def test_a_package_json_scan_shows_the_name_written_in_the_file(
    monkeypatch: pytest.MonkeyPatch, package_json_text: str, expected_name: str
) -> None:
    # Like the real thing: npm's lockfile carries the sanitised placeholder name.
    lockfile_from_npm = '{"name": "scan-target", "lockfileVersion": 3, "packages": {"": {"name": "scan-target"}}}'
    monkeypatch.setattr(dependency_resolver, "generate_lockfile_from_package_json", lambda text: lockfile_from_npm)

    result = dependency_resolver.resolve_dependencies(package_json_text=package_json_text)

    assert result.project_name == expected_name
