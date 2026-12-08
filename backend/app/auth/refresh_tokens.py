# refresh_tokens.py: the gym's MEMBERSHIP CARD (refresh token).
#
# The card is a long random secret kept in an httpOnly cookie, so page JavaScript can
# never read it. It is NOT a JWT: it is just random bytes, and the server remembers
# which ones are valid. Its only job is to get a new day pass (access token) when the
# old one expires. The front desk (our database) keeps only a HASH of each card, like
# a list of fingerprints, so a stolen database cannot be used to make working cards.
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from app import config


def generate_refresh_token() -> str:
    """Make a new membership card: 32 random bytes as text (256 bits, impossible to guess).

    Example: generate_refresh_token() -> "Qm3x...x9Zw" (different every time)
    """
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str) -> str:
    """Fingerprint a card. This is what the database stores.

    Plain SHA-256 is enough here (unlike passwords) because the card is already
    256 random bits, so there is nothing to brute-force.
    Example: hash_refresh_token("abc") -> "ba7816bf8f01cfea..." (always the same for the same card)
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def current_time_text() -> str:
    """Now in UTC as text. Same-format texts sort in time order, so we can compare them directly."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def grace_cutoff_time_text() -> str:
    """Cards swapped at or after this moment are "just swapped" (REFRESH_REUSE_GRACE_SECONDS ago)."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=config.REFRESH_REUSE_GRACE_SECONDS)
    return cutoff.isoformat(timespec="seconds")


def expiry_time_text() -> str:
    """When a card issued right now stops working (REFRESH_TOKEN_EXPIRE_DAYS from now)."""
    expires_at = datetime.now(timezone.utc) + timedelta(days=config.REFRESH_TOKEN_EXPIRE_DAYS)
    return expires_at.isoformat(timespec="seconds")
