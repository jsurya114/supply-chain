# refresh_popular_packages.py: rewrites app/data/popular_packages.json, the list of popular npm package names that the
# typosquatting signal compares against. Needs the internet. Run it about twice a year:
#     cd backend && PYTHONPATH=. .venv/bin/python scripts/refresh_popular_packages.py
#     By default it downloads ONLY the reviewed, pinned version below and checks its sha512. To try a newer version, review
#     it first, then pass --version X.Y.Z --integrity sha512-... (the integrity you reviewed).
#     The very first run (no old file yet) needs --first-run. Otherwise a missing or unreadable old file stops the script.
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
#   - the new list is compared with the old one: added and removed names are printed in full; too many removed names, a removed
#     top-ranked name, or ANY added name that looks like an old name is refused until a person approves it
#   - the new file is written to a temporary file first and swapped in at the end, so a stopped run cannot damage the old list
import argparse
import base64
import hashlib
import io
import json
import os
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
MAX_ALLOWED_REMOVED = 0.10              # refuse a new list that drops more than 10% of the old names
TOP_NAMES_WATCHED = 1000                # removing any of the 1,000 most popular old names needs a person's approval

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


def too_many_removed(old_count: int, removed_count: int) -> bool:
    """True when more than MAX_ALLOWED_REMOVED of the old names are gone. A list cut short could hide look-alikes.
    Counted by names that really disappeared (not by list length, which new additions could hide)."""
    return old_count > 0 and removed_count > old_count * MAX_ALLOWED_REMOVED


def removed_top_names(old: list[str], removed: list[str]) -> list[str]:
    """Removed names that were among the most popular OLD names (the old file is our trusted baseline)."""
    top = set(old[:TOP_NAMES_WATCHED])
    return [name for name in removed if name in top]


def suspicious_additions(old: list[str], added: list[str]) -> list[tuple[str, str]]:
    """EVERY added name that looks like a name of the old list: [(added name, old name it imitates)].
    A poisoned source could add "reqeust" so the real squat stops being flagged. We do not use the new list's order
    to decide what is "popular enough" (the attacker controls that order), so a person looks at each one."""
    old_names = build_popular_names(old, "old list")
    found: list[tuple[str, str]] = []
    for name in added:
        match = find_lookalike(name, old_names)
        if match is not None:
            found.append((name, match.popular_name))
    return found


def print_names(title: str, names: list[str]) -> None:
    """Print every name (never cut short: a person has to be able to see them all)."""
    print(f"{title} ({len(names)}): {', '.join(names) or 'none'}")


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
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(f'{header},\n "names": [\n{lines}\n ]\n}}\n')
    os.replace(temporary, path)  # swap in at the end: a stopped run never leaves a half-written list


def load_old_names(path: Path, first_run: bool) -> list[str]:
    """The names in the file we are about to replace. It is our trusted baseline, so anything odd stops the script.
    Only a missing file is allowed, and only with --first-run."""
    if not path.exists():
        if first_run:
            return []
        raise ValueError(f"{path} does not exist. Pass --first-run if this is really the first run.")
    try:
        names = json.loads(path.read_text())["names"]
    except (OSError, ValueError, KeyError, TypeError) as problem:
        raise ValueError(f"The old list {path} cannot be read ({problem}). Fix it first; nothing was saved.") from problem
    if not isinstance(names, list) or not names or not all(isinstance(name, str) for name in names):
        raise ValueError(f"The old list {path} is empty or not a list of names. Fix it first; nothing was saved.")
    return names


def main() -> int:
    parser = argparse.ArgumentParser(description="Refresh app/data/popular_packages.json from npm-high-impact.")
    parser.add_argument("--version", default=PINNED_VERSION, help=f"exact version of npm-high-impact (default: the reviewed {PINNED_VERSION})")
    parser.add_argument("--integrity", default=PINNED_INTEGRITY, help="the sha512-... integrity you reviewed for that version")
    parser.add_argument("--first-run", action="store_true", help="allow a missing old file (only for the very first run)")
    parser.add_argument("--approve-lookalikes", default="", help="comma-separated added names you checked by hand and accept")
    parser.add_argument("--approve-removals", default="", help="comma-separated top-ranked removed names you checked and accept")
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

    try:
        old_names = load_old_names(OUTPUT_FILE, arguments.first_run)
    except ValueError as problem:
        print(problem)
        return 1
    added, removed = compare_lists(old_names, names)
    print_names("Added", added)
    print_names("Removed", removed)
    if too_many_removed(len(old_names), len(removed)):
        print(f"{len(removed)} of the {len(old_names)} old names are gone (more than {MAX_ALLOWED_REMOVED:.0%}). Nothing was saved.")
        return 1
    approved_removals = {name.strip() for name in arguments.approve_removals.split(",") if name.strip()}
    unapproved_removals = [name for name in removed_top_names(old_names, removed) if name not in approved_removals]
    approved = {name.strip() for name in arguments.approve_lookalikes.split(",") if name.strip()}
    suspicious = [(name, target) for name, target in suspicious_additions(old_names, added) if name not in approved]
    if unapproved_removals or suspicious:
        for name in unapproved_removals:
            print(f"CHECK BY HAND: '{name}' was among the {TOP_NAMES_WATCHED} most popular names and was removed.")
        for name, target in suspicious:
            print(f"CHECK BY HAND: new name '{name}' looks like the old name '{target}'.")
        print("Nothing was saved. If you checked them, run again with --approve-removals a,b and/or --approve-lookalikes c,d")
        return 1

    write_document(build_document(names, arguments.version, dropped, date.today()), OUTPUT_FILE)
    print(f"Saved {len(names)} names ({OUTPUT_FILE.stat().st_size:,} bytes) from {SOURCE_PACKAGE} {arguments.version}; dropped {len(dropped)}: {dropped}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
