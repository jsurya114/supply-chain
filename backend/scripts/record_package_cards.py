# record_package_cards.py: saves the REAL registry "cards" (PackageMetadata) of every package in our own two lockfiles
# (frontend and sample-project) into one test fixture, so the zero-flag test can run offline.
# Run it only when you want fresh data (it needs the internet):
#     cd backend && PYTHONPATH=. .venv/bin/python scripts/record_package_cards.py
#
# Only the fields of PackageMetadata are kept (what the signals read); nothing else from the registry is stored.
import json
import sys
import time
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path

from app.npm_registry import find_package_metadata
from app.parsing.dependency_resolver import resolve_dependencies
from app.vulnerabilities.cache import LookupCache

ROOT = Path(__file__).resolve().parents[2]
LOCKFILES = ["frontend/package-lock.json", "sample-project/package-lock.json"]
OUTPUT_FILE = ROOT / "backend" / "tests" / "sample_data" / "package_cards.json"


def card_to_json(card) -> dict:
    return {key: value.isoformat() if isinstance(value, datetime) else value for key, value in asdict(card).items()}


def main() -> int:
    packages = []
    for lockfile in LOCKFILES:
        packages += resolve_dependencies(lockfile_text=(ROOT / lockfile).read_text()).packages
    lookup = find_package_metadata(packages, cache=LookupCache())
    # The downloads API rate-limits scoped names. A fixture with unknown download counts would test less, so ask again
    # (slowly) for only the cards that miss their count.
    for attempt in range(5):
        missing = [package for package in packages if lookup.metadata[f"{package.name}@{package.version}"].weekly_downloads is None]
        if not missing:
            break
        print(f"round {attempt + 1}: {len(missing)} cards still miss their download count; waiting 30 s")
        time.sleep(30)
        again = find_package_metadata(missing, cache=LookupCache())
        lookup.metadata.update({key: card for key, card in again.metadata.items() if card.weekly_downloads is not None})
    if lookup.unavailable:
        print(f"{len(lookup.unavailable)} packages were unavailable; not saving a fixture with holes: {lookup.unavailable[:10]}")
        return 1
    document = {
        "_recorded": {
            "on": date.today().isoformat(),
            "from": f"Real npm registry answers for every package in {', '.join(LOCKFILES)}, turned into PackageMetadata cards.",
            "note": "Values are real as of that day. 'fetched_at' is the day of recording and is used as 'today' by the signals.",
            "partial_cards": sorted(key for key, card in lookup.metadata.items() if card.partial),
        },
        "cards": {key: card_to_json(card) for key, card in sorted(lookup.metadata.items())},
    }
    OUTPUT_FILE.write_text(json.dumps(document, indent=0, sort_keys=True) + "\n")
    print(f"saved {len(document['cards'])} cards, {OUTPUT_FILE.stat().st_size:,} bytes; partial: {document['_recorded']['partial_cards']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
