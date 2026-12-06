# conftest.py: shared pytest setup. Every test gets its own empty temporary database,
# so tests never touch (or depend on) the real supply_chain.db file.
from pathlib import Path

import pytest

from app import config
from app.database import create_tables


@pytest.fixture(autouse=True)
def temporary_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    database_file = tmp_path / "test_supply_chain.db"
    monkeypatch.setattr(config, "DATABASE_URL", f"sqlite:///{database_file}")
    create_tables()
    return database_file
