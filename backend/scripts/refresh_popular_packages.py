# refresh_popular_packages.py: rewrites app/data/popular_packages.json, the list of popular npm package names that the
# typosquatting signal compares against. Needs the internet. Run it about twice a year:
#     cd backend && PYTHONPATH=. .venv/bin/python scripts/refresh_popular_packages.py
#     (optional: --version 1.14.0 to pin an exact version of the source package)
#
# Source: the npm package "npm-high-impact" by Titus Wormer (wooorm), MIT licensed. Its names were crawled via ecosyste.ms.
# "Popular" there means 1,000,000+ weekly downloads, or 500+ dependent packages (npm's own "high-impact" definition).
#
# SAFETY: the downloaded package is untrusted. We never install it and never run anything from it.
#   - the file is fetched from the official registry and checked against the registry's own sha1 checksum
#   - it is opened IN MEMORY and only ONE file is read (lib/top.js); nothing is extracted to disk
#   - that file is read as plain text with a regular expression; it is never imported or run
#   - every name is checked against our package-name rule before it is kept
import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
from datetime import date
from pathlib import Path

import httpx

from app import config

OUTPUT_FILE = Path(__file__).resolve().parents[1] / "app" / "data" / "popular_packages.json"
SOURCE_PACKAGE = "npm-high-impact"
DATA_FILE_INSIDE_TARBALL = "package/lib/top.js"
MAX_DOWNLOAD_BYTES = 5 * 1024 * 1024     # the real file is about 340 KB; anything near this size is wrong
MAX_DATA_FILE_BYTES = 5 * 1024 * 1024
MIN_EXPECTED_NAMES = 1000                # a much shorter list means the file format changed; refuse to save it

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


def read_one_file_from_tarball(tarball: bytes, wanted: str) -> bytes:
    """Read ONE file out of a .tgz held in memory. Nothing is written to disk."""
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
        member = archive.getmember(wanted)
        if not member.isfile() or member.size > MAX_DATA_FILE_BYTES:
            raise ValueError(f"{wanted} is not a normal file of a sensible size.")
        extracted = archive.extractfile(member)
        if extracted is None:
            raise ValueError(f"Could not read {wanted}.")
        return extracted.read(MAX_DATA_FILE_BYTES + 1)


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


def main() -> int:
    parser = argparse.ArgumentParser(description="Refresh app/data/popular_packages.json from npm-high-impact.")
    parser.add_argument("--version", help="exact version of npm-high-impact (default: the latest)")
    arguments = parser.parse_args()

    with httpx.Client(timeout=60, follow_redirects=False) as client:
        info = client.get(f"{config.NPM_REGISTRY_URL}{SOURCE_PACKAGE}").raise_for_status().json()
        version = arguments.version or info["dist-tags"]["latest"]
        distribution = info["versions"][version]["dist"]
        tarball_address = distribution["tarball"]
        if not tarball_address.startswith(config.NPM_REGISTRY_URL):
            print(f"Refusing to download from {tarball_address}: not the official registry.")
            return 1
        tarball = client.get(tarball_address).raise_for_status().content

    if len(tarball) > MAX_DOWNLOAD_BYTES or hashlib.sha1(tarball).hexdigest() != distribution["shasum"]:
        print("The download is too big or does not match the registry's checksum. Nothing was saved.")
        return 1

    names, dropped = keep_valid_names(parse_names(read_one_file_from_tarball(tarball, DATA_FILE_INSIDE_TARBALL).decode("utf-8")))
    if len(names) < MIN_EXPECTED_NAMES:
        print(f"Only {len(names)} names found; the file format has probably changed. Nothing was saved.")
        return 1

    write_document(build_document(names, version, dropped, date.today()), OUTPUT_FILE)
    print(f"Saved {len(names)} names ({OUTPUT_FILE.stat().st_size:,} bytes) from {SOURCE_PACKAGE} {version}; dropped {len(dropped)}: {dropped}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
