# conftest.py: shared pytest setup. Every test gets its own empty temporary database
# (so tests never touch the real supply_chain.db), a test-only login secret, and fast
# password hashing (bcrypt cost 4 instead of 12) so the suite stays quick.
from pathlib import Path

import pytest

from app import config
from app.database import create_tables

TEST_JWT_SECRET = "test-only-secret-" + "x" * 60  # 75 bytes: long enough for every JWT algorithm


@pytest.fixture(autouse=True)
def temporary_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    database_file = tmp_path / "test_supply_chain.db"
    monkeypatch.setattr(config, "DATABASE_URL", f"sqlite:///{database_file}")
    monkeypatch.setattr(config, "JWT_SECRET_KEY", TEST_JWT_SECRET)
    monkeypatch.setattr(config, "BCRYPT_ROUNDS", 4)
    monkeypatch.setattr(config, "COOKIE_SECURE", False)
    monkeypatch.setattr(config, "FRONTEND_ORIGIN", "http://localhost:5173")
    monkeypatch.setattr(config, "ACCESS_TOKEN_EXPIRE_MINUTES", 15)
    create_tables()
    return database_file
