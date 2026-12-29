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


# ---- hardening: size limits, pinned integrity, comparing with the old list ----

def gzip_bytes(content: bytes) -> bytes:
    import gzip
    return gzip.compress(content)


def test_a_download_over_the_limit_is_stopped_while_streaming() -> None:
    import httpx
    refresh = load_refresh_script()
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, content=b"x" * 5000)))

    assert refresh.download_limited(client, "https://registry.npmjs.org/a.tgz", max_bytes=10_000) == b"x" * 5000
    with pytest.raises(ValueError):
        refresh.download_limited(client, "https://registry.npmjs.org/a.tgz", max_bytes=4999)


def test_a_failed_download_is_an_error_not_an_empty_list() -> None:
    import httpx
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(503)))

    with pytest.raises(httpx.HTTPStatusError):
        load_refresh_script().download_limited(client, "https://registry.npmjs.org/a.tgz")


def test_a_tiny_file_that_unzips_to_a_huge_one_is_refused() -> None:
    refresh = load_refresh_script()
    bomb = gzip_bytes(b"\0" * 3_000_000)  # about 3 KB zipped

    assert len(bomb) < 10_000
    assert refresh.unzip_limited(bomb, max_bytes=3_000_000) == b"\0" * 3_000_000
    with pytest.raises(ValueError):
        refresh.unzip_limited(bomb, max_bytes=1_000_000)


def test_the_tarball_reader_also_refuses_an_unzip_bomb(monkeypatch: pytest.MonkeyPatch) -> None:
    refresh = load_refresh_script()
    monkeypatch.setattr(refresh, "MAX_UNPACKED_BYTES", 10_000)
    with pytest.raises(ValueError):
        refresh.read_one_file_from_tarball(gzip_bytes(b"\0" * 1_000_000), "package/lib/top.js")


def test_the_integrity_check_accepts_only_the_exact_file() -> None:
    import base64
    import hashlib
    refresh = load_refresh_script()
    data = b"some tarball bytes"
    good = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()

    assert refresh.integrity_matches(data, good)
    assert not refresh.integrity_matches(data + b"!", good)
    assert not refresh.integrity_matches(data, "sha512-AAAA")


def test_the_pinned_version_and_integrity_are_set_and_a_new_version_needs_its_own(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    refresh = load_refresh_script()
    assert refresh.PINNED_INTEGRITY.startswith("sha512-") and refresh.PINNED_VERSION
    monkeypatch.setattr("sys.argv", ["refresh", "--version", "9.9.9"])  # no --integrity given

    assert refresh.main() == 1  # refused before any network call
    assert "needs its own reviewed --integrity" in capsys.readouterr().out


def test_added_and_removed_names_are_listed_in_order() -> None:
    added, removed = load_refresh_script().compare_lists(["a", "b", "c"], ["c", "d", "a", "e"])

    assert added == ["d", "e"] and removed == ["b"]


def test_too_many_removed_names_are_refused_even_if_new_names_hide_the_length() -> None:
    refresh = load_refresh_script()

    assert refresh.too_many_removed(1000, 101)
    assert not refresh.too_many_removed(1000, 100)
    assert not refresh.too_many_removed(0, 10)  # no old list: nothing to compare
    old = [f"name-{number}" for number in range(1000)]
    new = old[300:] + [f"new-name-{number}" for number in range(300)]  # same length, 300 names swapped out
    assert len(new) == len(old)
    assert refresh.too_many_removed(len(old), len(refresh.compare_lists(old, new)[1]))


def test_removing_a_top_ranked_old_name_is_reported() -> None:
    refresh = load_refresh_script()
    old = [f"name-{number}" for number in range(2000)]

    assert refresh.removed_top_names(old, ["name-5", "name-1500"]) == ["name-5"]


def test_every_added_name_that_looks_like_an_old_name_is_flagged_whatever_its_rank() -> None:
    refresh = load_refresh_script()
    old = ["lodash", "express", "chalk"] + [f"filler-package-{number}" for number in range(40)]

    assert refresh.suspicious_additions(old, ["lodahs", "totally-different-name"]) == [("lodahs", "lodash")]
    # even next to a name of similar popularity: the order of the new list is controlled by the source, so it is not trusted
    assert refresh.suspicious_additions(["filler-a-1", "reacts"], ["reactz"]) == [("reactz", "reacts")]


def test_a_missing_or_broken_old_list_stops_the_script_unless_first_run(tmp_path: Path) -> None:
    refresh = load_refresh_script()
    missing, broken, empty = tmp_path / "missing.json", tmp_path / "broken.json", tmp_path / "empty.json"
    broken.write_text("{not json")
    empty.write_text('{"names": []}')

    assert refresh.load_old_names(missing, first_run=True) == []
    for path in (missing, broken, empty):
        with pytest.raises(ValueError):
            refresh.load_old_names(path, first_run=False)
    for path in (broken, empty):
        with pytest.raises(ValueError):  # --first-run only excuses a MISSING file
            refresh.load_old_names(path, first_run=True)


def test_the_new_list_is_swapped_in_at_the_end_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    refresh = load_refresh_script()
    folder = tmp_path / "output"  # tmp_path also holds a database file from a shared fixture
    folder.mkdir()
    target = folder / "list.json"
    target.write_text("old")

    refresh.write_document(refresh.build_document(["lodash"], "1.0.0", [], datetime(2026, 1, 2).date()), target)

    assert json.loads(target.read_text())["names"] == ["lodash"]
    assert [path.name for path in folder.iterdir()] == ["list.json"]


def test_the_script_refuses_to_save_a_poisoned_list_until_a_person_approves(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """End to end with a fake download: the old file stays untouched when a look-alike name was added."""
    import base64
    import hashlib
    import httpx
    refresh = load_refresh_script()
    old_names = ["lodash", "express", "chalk"] + [f"filler-package-{number}" for number in range(1100)]
    output = tmp_path / "popular.json"
    refresh.write_document(refresh.build_document(old_names, "1.0.0", [], datetime(2026, 1, 1).date()), output)
    original_text = output.read_text()

    new_names = old_names + ["lodahs"]
    top_js = ("export const top = [\n" + "".join(f"  '{name}',\n" for name in new_names) + "]\n").encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        member = tarfile.TarInfo("package/lib/top.js")
        member.size = len(top_js)
        archive.addfile(member, io.BytesIO(top_js))
    tarball = buffer.getvalue()
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode()

    def fake_registry(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(".tgz"):
            return httpx.Response(200, content=tarball)
        return httpx.Response(200, json={"versions": {"1.0.0": {"dist": {"tarball": "https://registry.npmjs.org/npm-high-impact/-/x-1.0.0.tgz"}}}})

    real_client = httpx.Client
    monkeypatch.setattr(refresh.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(fake_registry), **kwargs))
    monkeypatch.setattr(refresh, "OUTPUT_FILE", output)
    arguments = ["refresh", "--version", "1.0.0", "--integrity", integrity]

    monkeypatch.setattr("sys.argv", arguments)
    assert refresh.main() == 1
    text = capsys.readouterr().out
    assert "Added (1): lodahs" in text and "CHECK BY HAND: new name 'lodahs' looks like the old name 'lodash'" in text
    assert output.read_text() == original_text  # nothing was saved

    monkeypatch.setattr("sys.argv", arguments + ["--approve-lookalikes", "lodahs"])
    assert refresh.main() == 0
    assert "lodahs" in json.loads(output.read_text())["names"]
