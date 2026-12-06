# test_file_upload.py: every way an upload can be wrong gets a clear message.
import pytest

from app.ingestion import file_upload
from app.ingestion.errors import IngestionError
from app.ingestion.file_upload import read_uploaded_file


def test_package_lock_goes_to_the_lockfile_field() -> None:
    files = read_uploaded_file("package-lock.json", b'{"packages": {}}')
    assert files.lockfile_text == '{"packages": {}}'
    assert files.package_json_text is None


def test_package_json_goes_to_the_package_json_field() -> None:
    files = read_uploaded_file("package.json", b'{"name": "demo"}')
    assert files.package_json_text == '{"name": "demo"}'
    assert files.lockfile_text is None


def test_a_folder_path_in_the_name_is_ignored() -> None:
    assert read_uploaded_file("../../etc/package.json", b"{}").package_json_text == "{}"
    assert read_uploaded_file("C:\\projects\\package-lock.json", b"{}").lockfile_text == "{}"


@pytest.mark.parametrize("name", ["notes.txt", "package.json.exe", "yarn.lock", "", None])
def test_other_file_names_are_rejected(name: str | None) -> None:
    with pytest.raises(IngestionError, match="package.json or package-lock.json"):
        read_uploaded_file(name, b"{}")


def test_empty_file_is_rejected() -> None:
    with pytest.raises(IngestionError, match="is empty"):
        read_uploaded_file("package.json", b"   \n")


def test_too_large_file_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(file_upload, "MAX_UPLOAD_BYTES", 10)
    with pytest.raises(IngestionError, match="too large"):
        read_uploaded_file("package.json", b"x" * 11)


def test_binary_file_is_rejected() -> None:
    with pytest.raises(IngestionError, match="not a readable text file"):
        read_uploaded_file("package.json", b"\xff\xfe\x00\x01")


def test_byte_order_mark_from_windows_editors_is_removed() -> None:
    assert read_uploaded_file("package.json", b'\xef\xbb\xbf{"name": "demo"}').package_json_text == '{"name": "demo"}'
