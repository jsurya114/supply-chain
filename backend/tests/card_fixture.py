# card_fixture.py: loads the recorded registry cards (tests/sample_data/package_cards.json) of the 116 frontend and 60
# sample-project packages. Recorded by scripts/record_package_cards.py. Real data, so a test on it is a false-positive check.
import json
from datetime import datetime
from pathlib import Path

from app.models import PackageMetadata

CARDS_FILE = Path(__file__).resolve().parent / "sample_data" / "package_cards.json"
DATE_FIELDS = ("fetched_at", "first_published", "last_release")


def load_recorded_cards() -> dict[str, PackageMetadata]:
    """{"lodash@4.17.21": PackageMetadata, ...}"""
    cards: dict[str, PackageMetadata] = {}
    for key, fields in json.loads(CARDS_FILE.read_text())["cards"].items():
        fields = dict(fields)
        for name in DATE_FIELDS:
            fields[name] = datetime.fromisoformat(fields[name]) if fields[name] else None
        cards[key] = PackageMetadata(**fields)
    return cards
