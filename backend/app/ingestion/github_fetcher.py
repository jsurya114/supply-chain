# github_fetcher.py: get package.json / package-lock.json out of a public GitHub repo.
# Steps: check the URL -> shallow clone into a temp folder -> read the two files ->
# delete the temp folder (always, even on errors).
#
# Safety:
#  - Only https://github.com/<owner>/<repo> is accepted (no other hosts, no ssh/file://).
#  - GIT_TERMINAL_PROMPT=0 so git can never wait for a password.
#  - Files are read only if they are real files inside the clone (a repo can contain
#    a symlink named package.json that points at a secret file on our server).
import re
import tempfile
from pathlib import Path

from git import Repo
from git.exc import GitCommandError

from app.config import GITHUB_CLONE_TIMEOUT_SECONDS, GITHUB_URL_PATTERN, MAX_UPLOAD_BYTES
from app.ingestion.errors import IngestionError
from app.ingestion.file_upload import DependencyFiles, decode_utf8


def validate_github_url(url: str) -> str:
    """Return the clean clone URL, or raise IngestionError.

    Example: "https://github.com/lodash/lodash.git/" -> "https://github.com/lodash/lodash"
             "https://evil.example/lodash/lodash" -> IngestionError
    """
    match = re.match(GITHUB_URL_PATTERN, (url or "").strip())
    if match is None:
        raise IngestionError("Please enter a GitHub repository link like https://github.com/owner/repository.")
    owner, repository = match.groups()
    if owner in (".", "..") or repository in (".", ".."):
        raise IngestionError("Please enter a GitHub repository link like https://github.com/owner/repository.")
    return f"https://github.com/{owner}/{repository}"


def repository_name(clean_url: str) -> str:
    """The project name to show for a GitHub scan. Takes a link already checked by validate_github_url.

    Example: "https://github.com/chalk/chalk" -> "chalk/chalk"
    """
    return clean_url.removeprefix("https://github.com/")


def clone_repository(clone_url: str, destination: Path) -> None:
    """Download only the latest snapshot (depth 1), not the whole history."""
    try:
        Repo.clone_from(
            clone_url,
            destination,
            depth=1,
            single_branch=True,
            env={"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"},
            kill_after_timeout=GITHUB_CLONE_TIMEOUT_SECONDS,
        )
    except GitCommandError as error:
        raise IngestionError(
            "Could not download this repository. Check that the link is correct and the repository is public."
        ) from error


def read_repository_file(repository_folder: Path, file_name: str) -> str | None:
    """Read one file from the repo root, or None if it does not exist.

    Refuses symlinks and anything bigger than MAX_UPLOAD_BYTES.
    """
    file_path = repository_folder / file_name
    if file_path.is_symlink():
        raise IngestionError(f"{file_name} in this repository is a link, not a real file, so it was not read.")
    if not file_path.is_file():
        return None
    if file_path.stat().st_size > MAX_UPLOAD_BYTES:
        raise IngestionError(f"{file_name} in this repository is too large.")
    return decode_utf8(file_path.read_bytes(), file_name)


def fetch_dependency_files(github_url: str) -> DependencyFiles:
    """Clone a repo, return its dependency files, and delete the clone.

    Takes: a GitHub link. Returns: DependencyFiles (package.json and/or lockfile text).
    Raises IngestionError (friendly) for a bad link, failed download, or a repo with
    no package.json or package-lock.json in its top folder.
    """
    clone_url = validate_github_url(github_url)

    with tempfile.TemporaryDirectory() as temp_folder:  # deleted automatically afterwards
        repository_folder = Path(temp_folder) / "repository"
        clone_repository(clone_url, repository_folder)

        files = DependencyFiles(
            package_json_text=read_repository_file(repository_folder, "package.json"),
            lockfile_text=read_repository_file(repository_folder, "package-lock.json"),
        )

    if files.package_json_text is None and files.lockfile_text is None:
        raise IngestionError(
            "This repository has no package.json or package-lock.json in its top folder, "
            "so there is nothing to scan. Only npm projects are supported."
        )
    return files
