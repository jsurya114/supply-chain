# refresh_popular_packages.py: rewrites app/data/popular_packages.json, the list of popular npm package names that the
# typosquatting signal compares against. Needs the internet. Run it about twice a year:
#     cd backend && PYTHONPATH=. .venv/bin/python scripts/refresh_popular_packages.py
#     By default it downloads ONLY the reviewed, pinned version below and checks its sha512. To try a newer version, review
#     it first, then pass --version X.Y.Z --integrity sha512-... (the integrity you reviewed).
#
# Source: the npm package "npm-high-impact" by Titus Wormer (wooorm), MIT licensed. Its names were crawled via ecosyste.ms.
# "Popular" there means 1,000,000+ weekly downloads, or 500+ dependent packages (npm's own "high-impact" definition).
#
# SAFETY: the downloaded package is untrusted. We never install it and never run anything from it.
#   - the version is PINNED (reviewed by a person) and its sha512 is written in this file, not taken from the registry
#   - the download is streamed and stops at a byte limit; the unzipped size is limited too (no "zip bomb")
#   - it is opened IN MEMORY and only ONE file is read (lib/top.js); nothing is extracted to disk
#   - that file is read as plain text with a regular expression; it is never imported or run
#   - every name is checked against our package-name rule before it is kept
#   - the new list is compared with the old one: a big drop in size is refused, added and removed names are printed, and an
#     added name that looks like a much more popular name is refused until a person approves it (--approve-lookalikes)
import argparse
import base64
import hashlib
import io
import json
import re
import sys
import tarfile
import zlib
from datetime import date
from pathlib import Path

import httpx

from app import config
from app.typosquat import find_lookalike
from app.typosquat.popular_names import build_popular_names

OUTPUT_FILE = Path(__file__).resolve().parents[1] / "app" / "data" / "popular_packages.json"
SOURCE_PACKAGE = "npm-high-impact"
DATA_FILE_INSIDE_TARBALL = "package/lib/top.js"
PINNED_VERSION = "1.14.0"                # the version a person reviewed (checked on 2026-12-29)
PINNED_INTEGRITY = "sha512-FNj2WFIotQzT3l8owcQ8HRKWn4Aw93RjPF9JvvOjShkzdYu3BxHC2LlK99Q/EQtOm3AjNsjv7n1SjRR8zu8aZA=="
MAX_DOWNLOAD_BYTES = 5 * 1024 * 1024    # the real download is about 340 KB; anything near this size is wrong
MAX_UNPACKED_BYTES = 20 * 1024 * 1024   # the real tar is about 1.2 MB once unzipped
MAX_DATA_FILE_BYTES = 5 * 1024 * 1024
MIN_EXPECTED_NAMES = 1000               # a much shorter list means the file format changed; refuse to save it
MAX_ALLOWED_DROP = 0.10                 # refuse a new list that is more than 10% shorter than the old one
MUCH_MORE_POPULAR = 5                   # "much more popular": its rank number is at least 5 times better (smaller)
MAX_NAMES_PRINTED = 100

DATA_LICENSE_NOTE = (
    "CC BY-SA 4.0, as read from the ecosyste.ms website footer (the site the names were crawled from). "
    "That is not an explicit statement about this data set, so check it again before redistributing. "
    "The source package npm-high-impact itself is MIT."
)


def parse_names(javascript_text: str) -> list[str]:
    """Read the names out of `export const top = [ 'a', 'b', ... ]` as plain text. The text is never run.

    Example: "export const top = [\\n  'lodash',\\n  'react'\\n]\\n" -> ["lodash", "react"]
    """
    if "export const top = [" not in javascript_text:
        raise ValueError("The data file does not look like we expect (no 'export const top = [').")
    block = javascript_text.split("export const top = [", 1)[1].split("]", 1)[0]
    return re.findall(r"^\s*'([^'\\]+)',?\s*$", block, re.MULTILINE)


def keep_valid_names(names: list[str]) -> tuple[list[str], list[str]]:
    """Split into (names we keep, names we drop). We drop anything our own package-name rule would not accept
    (a few very old npm names contain capital letters) and repeated names. The order is kept: most popular first."""
    kept: list[str] = []
    dropped: list[str] = []
    seen: set[str] = set()
    for name in names:
        if name in seen or not re.fullmatch(config.PACKAGE_NAME_REGEX, name):
            dropped.append(name)
            continue
        seen.add(name)
        kept.append(name)
    return kept, dropped


def download_limited(client: httpx.Client, address: str, max_bytes: int = MAX_DOWNLOAD_BYTES) -> bytes:
    """Download in small pieces and stop as soon as the limit is passed (the whole answer is never held first)."""
    chunks: list[bytes] = []
    total = 0
    with client.stream("GET", address) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"The download is bigger than {max_bytes:,} bytes. Stopped.")
            chunks.append(chunk)
    return b"".join(chunks)


def integrity_matches(data: bytes, expected: str) -> bool:
    """npm writes integrity as "sha512-" + the base64 of the sha512 hash of the file."""
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode() == expected


def unzip_limited(zipped: bytes, max_bytes: int) -> bytes:
    """Unzip a .gz, but refuse to produce more than max_bytes (a tiny file can unzip to gigabytes)."""
    decompressor = zlib.decompressobj(wbits=31)  # 31 = gzip format
    unpacked = decompressor.decompress(zipped, max_bytes + 1)
    if len(unpacked) > max_bytes or decompressor.unconsumed_tail:
        raise ValueError(f"The file unzips to more than {max_bytes:,} bytes. Stopped.")
    return unpacked


def read_one_file_from_tarball(tarball: bytes, wanted: str) -> bytes:
    """Read ONE file out of a .tgz held in memory. Nothing is written to disk."""
    with tarfile.open(fileobj=io.BytesIO(unzip_limited(tarball, MAX_UNPACKED_BYTES)), mode="r:") as archive:
        member = archive.getmember(wanted)
        if not member.isfile() or member.size > MAX_DATA_FILE_BYTES:
            raise ValueError(f"{wanted} is not a normal file of a sensible size.")
        extracted = archive.extractfile(member)
        if extracted is None:
            raise ValueError(f"Could not read {wanted}.")
        return extracted.read(MAX_DATA_FILE_BYTES + 1)


def compare_lists(old: list[str], new: list[str]) -> tuple[list[str], list[str]]:
    """(added, removed) names, each in list order."""
    old_set, new_set = set(old), set(new)
    return [name for name in new if name not in old_set], [name for name in old if name not in new_set]


def drop_is_too_big(old_count: int, new_count: int) -> bool:
    """True when the new list is more than MAX_ALLOWED_DROP shorter. A list cut short could hide look-alikes."""
    return old_count > 0 and new_count < old_count * (1 - MAX_ALLOWED_DROP)


def suspicious_additions(old: list[str], new: list[str], added: list[str]) -> list[tuple[str, str]]:
    """Added names that look like a much more popular name: [(added name, name it imitates)].
    A poisoned source could add "reqeust" to the list so the real squat stops being flagged; so we look at every
    new name through the OLD list. The rank comes from the new list (index 0 is the most popular)."""
    old_names = build_popular_names(old, "old list")
    rank = {name: place for place, name in enumerate(new)}
    found: list[tuple[str, str]] = []
    for name in added:
        match = find_lookalike(name, old_names)
        if match is None:
            continue
        target_rank = rank.get(match.popular_name)
        if target_rank is None or target_rank * MUCH_MORE_POPULAR <= rank[name]:
            found.append((name, match.popular_name))
    return found


def print_names(title: str, names: list[str]) -> None:
    shown = ", ".join(names[:MAX_NAMES_PRINTED]) + (f" ... and {len(names) - MAX_NAMES_PRINTED} more" if len(names) > MAX_NAMES_PRINTED else "")
    print(f"{title} ({len(names)}): {shown or 'none'}")


def build_document(names: list[str], version: str, dropped: list[str], today: date) -> dict:
    return {
        "notice": {
            "what": "Popular npm package names, most popular first. Used only to spot look-alike names (typosquatting).",
            "source": f"{SOURCE_PACKAGE} by Titus Wormer (wooorm), version {version}, https://github.com/wooorm/npm-high-impact",
            "crawled_via": "ecosyste.ms (https://ecosyste.ms)",
            "popular_means": "1,000,000 or more weekly downloads, or 500 or more dependent packages (npm's 'high-impact' definition)",
            "downloaded_on": today.isoformat(),
            "count": len(names),
            "dropped_names": dropped,
            "license": DATA_LICENSE_NOTE,
            "caveat": "Download counts can be gamed, so a few names here are not truly popular.",
        },
        "names": names,
    }


def write_document(document: dict, path: Path) -> None:
    """The header is pretty-printed, and the names go one per line so a refresh shows a readable diff."""
    header = json.dumps({"notice": document["notice"]}, indent=1)[:-2]  # drop the closing "\n}" to continue the object
    lines = ",\n".join(f"  {json.dumps(name)}" for name in document["names"])
    path.write_text(f'{header},\n "names": [\n{lines}\n ]\n}}\n')


def load_old_names(path: Path) -> list[str]:
    """The names in the file we are about to replace ([] if there is none yet)."""
    try:
        return list(json.loads(path.read_text())["names"])
    except (OSError, ValueError, KeyError, TypeError):
        return []


def main() -> int:
    parser = argparse.ArgumentParser(description="Refresh app/data/popular_packages.json from npm-high-impact.")
    parser.add_argument("--version", default=PINNED_VERSION, help=f"exact version of npm-high-impact (default: the reviewed {PINNED_VERSION})")
    parser.add_argument("--integrity", default=PINNED_INTEGRITY, help="the sha512-... integrity you reviewed for that version")
    parser.add_argument("--approve-lookalikes", default="", help="comma-separated added names you checked by hand and accept")
    arguments = parser.parse_args()
    if arguments.version != PINNED_VERSION and arguments.integrity == PINNED_INTEGRITY:
        print("A different version needs its own reviewed --integrity. Nothing was saved.")
        return 1

    with httpx.Client(timeout=60, follow_redirects=False) as client:
        info = client.get(f"{config.NPM_REGISTRY_URL}{SOURCE_PACKAGE}").raise_for_status().json()
        tarball_address = info["versions"][arguments.version]["dist"]["tarball"]
        if not tarball_address.startswith(config.NPM_REGISTRY_URL):
            print(f"Refusing to download from {tarball_address}: not the official registry.")
            return 1
        tarball = download_limited(client, tarball_address)

    if not integrity_matches(tarball, arguments.integrity):
        print("The download does not match the reviewed sha512 integrity. Nothing was saved.")
        return 1

    names, dropped = keep_valid_names(parse_names(read_one_file_from_tarball(tarball, DATA_FILE_INSIDE_TARBALL).decode("utf-8")))
    if len(names) < MIN_EXPECTED_NAMES:
        print(f"Only {len(names)} names found; the file format has probably changed. Nothing was saved.")
        return 1

    old_names = load_old_names(OUTPUT_FILE)
    added, removed = compare_lists(old_names, names)
    print_names("Added", added)
    print_names("Removed", removed)
    if drop_is_too_big(len(old_names), len(names)):
        print(f"The new list ({len(names)}) is more than {MAX_ALLOWED_DROP:.0%} shorter than the old one ({len(old_names)}). Nothing was saved.")
        return 1
    approved = {name.strip() for name in arguments.approve_lookalikes.split(",") if name.strip()}
    suspicious = [(name, target) for name, target in suspicious_additions(old_names, names, added) if name not in approved]
    if suspicious:
        for name, target in suspicious:
            print(f"CHECK BY HAND: new name '{name}' looks like the much more popular '{target}'.")
        print("Nothing was saved. If you checked them and they are real, run again with --approve-lookalikes name1,name2")
        return 1

    write_document(build_document(names, arguments.version, dropped, date.today()), OUTPUT_FILE)
    print(f"Saved {len(names)} names ({OUTPUT_FILE.stat().st_size:,} bytes) from {SOURCE_PACKAGE} {arguments.version}; dropped {len(dropped)}: {dropped}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
