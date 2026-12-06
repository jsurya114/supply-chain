# test_github_fetcher.py: URL safety, reading repo files, and cleaning up the temp folder.
# The real `git clone` is replaced by a fake that just writes files, so tests are fast and offline.
from pathlib import Path

import pytest

from app.ingestion import github_fetcher
from app.ingestion.errors import IngestionError
from app.ingestion.github_fetcher import fetch_dependency_files, validate_github_url


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://github.com/lodash/lodash", "https://github.com/lodash/lodash"),
        ("https://github.com/lodash/lodash.git", "https://github.com/lodash/lodash"),
        ("https://github.com/lodash/lodash/", "https://github.com/lodash/lodash"),
        ("  https://github.com/expressjs/express  ", "https://github.com/expressjs/express"),
        ("https://github.com/some-user/my.repo_name", "https://github.com/some-user/my.repo_name"),
    ],
)
def test_valid_github_links_are_cleaned(url: str, expected: str) -> None:
    assert validate_github_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/lodash/lodash",                 # not https
        "https://gitlab.com/lodash/lodash",                # other host
        "https://github.com.evil.example/lodash/lodash",   # look-alike host
        "https://evil.example/https://github.com/a/b",
        "https://user:pass@github.com/lodash/lodash",      # credentials in the link
        "git@github.com:lodash/lodash.git",                # ssh
        "file:///etc/passwd",
        "https://github.com/lodash",                       # no repository
        "https://github.com/lodash/lodash/tree/main",      # extra path
        "https://github.com/lodash/lodash?x=1",
        "https://github.com/../lodash",
        "https://github.com/lodash/..",
        "",
        "not a url",
    ],
)
def test_anything_but_a_plain_github_repo_link_is_rejected(url: str) -> None:
    with pytest.raises(IngestionError, match="GitHub repository link"):
        validate_github_url(url)


def fake_clone(files: dict[str, str], used_folders: list[Path] | None = None):
    """Build a stand-in for clone_repository that writes `files` into the destination."""

    def clone(clone_url: str, destination: Path) -> None:
        destination.mkdir(parents=True)
        for name, content in files.items():
            (destination / name).write_text(content)
        if used_folders is not None:
            used_folders.append(destination)

    return clone


def test_reads_both_files_from_the_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(github_fetcher, "clone_repository", fake_clone({"package.json": '{"a":1}', "package-lock.json": '{"b":2}'}))
    files = fetch_dependency_files("https://github.com/lodash/lodash")
    assert (files.package_json_text, files.lockfile_text) == ('{"a":1}', '{"b":2}')


def test_a_repo_with_only_package_json_is_fine(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(github_fetcher, "clone_repository", fake_clone({"package.json": "{}"}))
    files = fetch_dependency_files("https://github.com/lodash/lodash")
    assert files.package_json_text == "{}"
    assert files.lockfile_text is None


def test_a_repo_without_npm_files_gives_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(github_fetcher, "clone_repository", fake_clone({"README.md": "hello", "setup.py": ""}))
    with pytest.raises(IngestionError, match="no package.json or package-lock.json"):
        fetch_dependency_files("https://github.com/someone/python-project")


def test_temp_folder_is_deleted_after_success_and_after_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    used_folders: list[Path] = []
    monkeypatch.setattr(github_fetcher, "clone_repository", fake_clone({"package.json": "{}"}, used_folders))
    fetch_dependency_files("https://github.com/a/b")

    monkeypatch.setattr(github_fetcher, "clone_repository", fake_clone({"README.md": ""}, used_folders))
    with pytest.raises(IngestionError):
        fetch_dependency_files("https://github.com/a/b")

    assert len(used_folders) == 2
    assert not any(folder.exists() for folder in used_folders)


def test_a_symlinked_package_json_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("server secret")

    def clone_with_symlink(clone_url: str, destination: Path) -> None:
        destination.mkdir(parents=True)
        (destination / "package.json").symlink_to(secret)

    monkeypatch.setattr(github_fetcher, "clone_repository", clone_with_symlink)
    with pytest.raises(IngestionError, match="is a link"):
        fetch_dependency_files("https://github.com/evil/repo")


def test_an_oversized_file_in_the_repo_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(github_fetcher, "MAX_UPLOAD_BYTES", 10)
    monkeypatch.setattr(github_fetcher, "clone_repository", fake_clone({"package.json": "x" * 11}))
    with pytest.raises(IngestionError, match="too large"):
        fetch_dependency_files("https://github.com/a/b")


def test_invalid_link_never_reaches_git(monkeypatch: pytest.MonkeyPatch) -> None:
    def clone_must_not_run(*args, **kwargs) -> None:
        raise AssertionError("git must not run for an invalid link")

    monkeypatch.setattr(github_fetcher, "clone_repository", clone_must_not_run)
    with pytest.raises(IngestionError):
        fetch_dependency_files("https://evil.example/a/b")
