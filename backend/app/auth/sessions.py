# sessions.py: the front desk's rules for day passes and membership cards.
#
#   log in   -> you get a day pass (access token) AND a membership card (refresh token)
#   refresh  -> show the card, get a NEW day pass and a NEW card; the old card is cancelled
#   old card shown again -> it was copied! cancel every card from that login
#   log out  -> the desk cancels your cards, so even a stolen copy is dead
from dataclasses import dataclass
import sqlite3
import uuid

from app.auth.errors import TokenError
from app.auth.refresh_token_repository import (
    cancel_if_still_active,
    cancel_whole_family,
    delete_expired_tokens,
    find_refresh_token,
    save_refresh_token,
)
from app.auth.refresh_tokens import current_time_text, expiry_time_text, generate_refresh_token, hash_refresh_token
from app.auth.tokens import create_access_token
from app.auth.user_repository import get_user_by_id
from app.models import User

SESSION_EXPIRED_MESSAGE = "Your session has expired. Please sign in again."


@dataclass
class SessionTokens:
    """What a successful login or refresh hands out."""

    access_token: str   # the day pass: goes in the JSON response, the browser keeps it in memory
    refresh_token: str  # the membership card: goes ONLY in the httpOnly cookie, never in the JSON


def issue_refresh_token(connection: sqlite3.Connection, user_id: int, family_id: str) -> str:
    """Print a new membership card, record its fingerprint, and return the secret."""
    token = generate_refresh_token()
    save_refresh_token(connection, user_id, hash_refresh_token(token), family_id, expiry_time_text())
    return token


def start_session(connection: sqlite3.Connection, user: User) -> SessionTokens:
    """Log in: give the user a day pass and a brand-new membership card (a new "family").

    Also clears out expired cards so the table stays small.
    """
    with connection:  # commits both changes together
        delete_expired_tokens(connection)
        refresh_token = issue_refresh_token(connection, user.id, family_id=uuid.uuid4().hex)
    return SessionTokens(access_token=create_access_token(user.id), refresh_token=refresh_token)


def refresh_session(connection: sqlite3.Connection, presented_token: str) -> tuple[User, SessionTokens]:
    """Swap a membership card for a new day pass and a new card (the old card is cancelled).

    Raises TokenError if the card is unknown, expired, or was already used.
    A card that was already used (or logged out) being shown AGAIN means someone
    copied it, so every card from that login is cancelled.
    """
    with connection:
        delete_expired_tokens(connection)  # tidy up first; an expired card is then simply "unknown"

    stored = find_refresh_token(connection, hash_refresh_token(presented_token))
    if stored is None or stored["expires_at"] <= current_time_text():
        raise TokenError(SESSION_EXPIRED_MESSAGE)

    user = get_user_by_id(connection, stored["user_id"])
    if user is None:
        raise TokenError(SESSION_EXPIRED_MESSAGE)

    # Cancel the old card and issue the new one in ONE step. If the old card was already
    # cancelled (by an earlier refresh or a logout), this is a reuse: cancel the whole family.
    with connection:
        old_card_was_active = cancel_if_still_active(connection, stored["id"])
        if old_card_was_active:
            new_token = issue_refresh_token(connection, user.id, family_id=stored["family_id"])
        else:
            cancel_whole_family(connection, stored["family_id"])
    # (We raise AFTER the block above: raising inside it would undo the cancelling.)
    if not old_card_was_active:
        raise TokenError(SESSION_EXPIRED_MESSAGE)

    return user, SessionTokens(access_token=create_access_token(user.id), refresh_token=new_token)


def end_session(connection: sqlite3.Connection, presented_token: str | None) -> None:
    """Log out: cancel the card and every other card from the same login. Safe to call with no card."""
    if not presented_token:
        return
    stored = find_refresh_token(connection, hash_refresh_token(presented_token))
    if stored is not None:
        with connection:
            cancel_whole_family(connection, stored["family_id"])
