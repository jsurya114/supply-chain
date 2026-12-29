# test_refresh_popular_packages.py: Phase 2, Step 4. The script that rebuilds app/data/popular_packages.json.
# Offline: it uses small tarballs built in memory, never the real download.
import importlib.util
import io
import json
import tarfile
from datetime import datetime
from pathlib import Path

import pytest


def load_refresh_script():
    path = Path(__file__).resolve().parents[1] / "scripts" / "refresh_popular_packages.py"
    spec = importlib.util.spec_from_file_location("refresh_popular_packages", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_refresh_script_reads_names_as_text() -> None:
    refresh = load_refresh_script()
    source = "export const top = [\n  'lodash',\n  '@types/node',\n  'react'\n]\n\nexport const topDownload = [\n  'other'\n]\n"

    assert refresh.parse_names(source) == ["lodash", "@types/node", "react"]


def test_the_refresh_script_refuses_a_file_in_an_unexpected_format() -> None:
    with pytest.raises(ValueError):
        load_refresh_script().parse_names("module.exports = ['a']")


def test_the_refresh_script_drops_invalid_and_repeated_names() -> None:
    kept, dropped = load_refresh_script().keep_valid_names(["lodash", "JSONStream", "lodash", "a b", "../x", "@s/p"])

    assert kept == ["lodash", "@s/p"] and dropped == ["JSONStream", "lodash", "a b", "../x"]


def test_the_refresh_script_reads_one_file_from_a_tarball_without_extracting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    refresh = load_refresh_script()
    empty_folder = tmp_path / "empty"
    empty_folder.mkdir()
    monkeypatch.chdir(empty_folder)  # if anything were extracted, it would land here
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in (("package/lib/top.js", b"export const top = [\n  'a-b'\n]\n"), ("package/evil.sh", b"touch /tmp/x")):
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))

    assert refresh.read_one_file_from_tarball(buffer.getvalue(), "package/lib/top.js") == b"export const top = [\n  'a-b'\n]\n"
    assert list(empty_folder.iterdir()) == []


def test_the_refresh_script_refuses_a_data_file_that_is_a_link(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        link = tarfile.TarInfo("package/lib/top.js")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        archive.addfile(link)

    with pytest.raises(ValueError):
        load_refresh_script().read_one_file_from_tarball(buffer.getvalue(), "package/lib/top.js")


def test_the_refresh_script_writes_valid_json_with_the_notice_first(tmp_path: Path) -> None:
    refresh = load_refresh_script()
    target = tmp_path / "list.json"

    refresh.write_document(refresh.build_document(["lodash", "react"], "1.2.3", ["JSV"], datetime(2026, 1, 2).date()), target)

    document = json.loads(target.read_text())
    assert document["names"] == ["lodash", "react"] and document["notice"]["count"] == 2
    assert document["notice"]["source"].startswith("npm-high-impact by Titus Wormer") and "1.2.3" in document["notice"]["source"]
    assert document["notice"]["dropped_names"] == ["JSV"] and "CC BY-SA 4.0" in document["notice"]["license"]
    assert target.read_text().index('"notice"') < target.read_text().index('"names"')
