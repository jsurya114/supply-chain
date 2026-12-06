# file_upload.py: check an uploaded dependency file before we trust it.
from dataclasses import dataclass

from app.config import ALLOWED_UPLOAD_FILENAMES, MAX_UPLOAD_BYTES
from app.ingestion.errors import IngestionError


@dataclass
class DependencyFiles:
    """The text of the dependency files we found. At least one is set."""

    package_json_text: str | None = None
    lockfile_text: str | None = None


def read_uploaded_file(filename: str | None, content: bytes) -> DependencyFiles:
    """Validate an upload and sort it into package.json or package-lock.json.

    Takes: the file name the browser sent and the file's bytes.
    Returns: DependencyFiles with the matching field filled in.
    Raises IngestionError (friendly message) for a wrong name, empty file,
    file that is too big, or text that is not UTF-8.
    Example: read_uploaded_file("package-lock.json", b'{"packages": {}}')
             -> DependencyFiles(lockfile_text='{"packages": {}}')
    """
    # Only the last part of the name counts, so "../../x/package.json" is just "package.json".
    base_name = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    if base_name not in ALLOWED_UPLOAD_FILENAMES:
        raise IngestionError("Please upload a file named package.json or package-lock.json.")
    if not content.strip():
        raise IngestionError(f"{base_name} is empty.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise IngestionError(f"{base_name} is too large (the limit is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB).")

    text = decode_utf8(content, base_name)
    if base_name == "package-lock.json":
        return DependencyFiles(lockfile_text=text)
    return DependencyFiles(package_json_text=text)


def decode_utf8(content: bytes, file_label: str) -> str:
    """Turn bytes into text, with a friendly error if it is not a text file."""
    try:
        return content.decode("utf-8-sig")  # utf-8-sig also drops a leading byte-order mark
    except UnicodeDecodeError as error:
        raise IngestionError(f"{file_label} is not a readable text file.") from error
