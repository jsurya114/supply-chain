# user_repository.py: saving and finding users. All user SQL lives here.
import sqlite3
from datetime import datetime, timezone

from app.models import User


class EmailAlreadyRegisteredError(Exception):
    """Another account already uses this email."""


def row_to_user(row: sqlite3.Row) -> User:
    return User(
        id=row["id"], name=row["name"], email=row["email"],
        password_hash=row["password_hash"], created_at=row["created_at"],
    )


def create_user(connection: sqlite3.Connection, name: str, email: str, password_hash: str) -> User:
    """Save a new user. The email must already be cleaned (lowercase).

    Raises EmailAlreadyRegisteredError if the email is taken. The database's UNIQUE
    rule decides this, so two people registering at the same moment cannot both win.
    """
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        cursor = connection.execute(
            "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (name, email, password_hash, created_at),
        )
        connection.commit()
    except sqlite3.IntegrityError as error:
        raise EmailAlreadyRegisteredError(email) from error
    return User(id=int(cursor.lastrowid), name=name, email=email, password_hash=password_hash, created_at=created_at)


def get_user_by_email(connection: sqlite3.Connection, email: str) -> User | None:
    """Find a user by (already cleaned) email, or None."""
    row = connection.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    return row_to_user(row) if row else None


def get_user_by_id(connection: sqlite3.Connection, user_id: int) -> User | None:
    """Find a user by id, or None."""
    row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return row_to_user(row) if row else None
