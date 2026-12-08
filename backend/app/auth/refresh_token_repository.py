# refresh_token_repository.py: the front desk's card list (all SQL for refresh tokens).
# These functions do NOT commit: the caller wraps them in `with connection:` so that
# several steps (cancel the old card + issue the new one) succeed or fail together.
import sqlite3

from app.auth.refresh_tokens import current_time_text


def save_refresh_token(
    connection: sqlite3.Connection, user_id: int, token_hash: str, family_id: str, expires_at: str
) -> None:
    """Record a newly issued card (its fingerprint only)."""
    connection.execute(
        "INSERT INTO refresh_tokens (user_id, token_hash, family_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, token_hash, family_id, current_time_text(), expires_at),
    )


def find_refresh_token(connection: sqlite3.Connection, token_hash: str) -> sqlite3.Row | None:
    """Look a card up by its fingerprint. None if the desk has never issued it (or it expired and was cleaned up)."""
    return connection.execute("SELECT * FROM refresh_tokens WHERE token_hash = ?", (token_hash,)).fetchone()


def rotate_if_still_active(connection: sqlite3.Connection, token_id: int) -> bool:
    """Cancel one card because it is being swapped, but only if nobody cancelled it already.
    Returns True if WE cancelled it.

    The check and the change happen in one SQL statement, so if two requests present
    the same card at the same moment, exactly one of them wins.
    """
    now = current_time_text()
    cursor = connection.execute(
        "UPDATE refresh_tokens SET revoked_at = ?, rotated_at = ? WHERE id = ? AND revoked_at IS NULL",
        (now, now, token_id),
    )
    return cursor.rowcount == 1


def family_has_active_token(connection: sqlite3.Connection, family_id: str) -> bool:
    """Is this login still alive? False after a logout or after theft was detected."""
    row = connection.execute(
        "SELECT 1 FROM refresh_tokens WHERE family_id = ? AND revoked_at IS NULL LIMIT 1", (family_id,)
    ).fetchone()
    return row is not None


def cancel_whole_family(connection: sqlite3.Connection, family_id: str) -> None:
    """Cancel every card issued from one login (used for logout and when a used card is shown again)."""
    connection.execute(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
        (current_time_text(), family_id),
    )


def delete_expired_tokens(connection: sqlite3.Connection) -> None:
    """Throw away cards that have expired, so the table does not grow forever.

    Cancelled-but-not-yet-expired cards are kept on purpose: we need them to spot
    someone presenting an old, cancelled card (a sign it was copied).
    """
    connection.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", (current_time_text(),))
