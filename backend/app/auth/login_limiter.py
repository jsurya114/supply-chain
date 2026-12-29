# login_limiter.py: stops password guessing by counting FAILED logins, per email and per IP address.
#
# Door-guard analogy: the guard keeps a notebook of wrong guesses. After 5 wrong guesses for one name, or 20 from one
# address, nobody gets another try for a while - not even with the right password - so guessing can never succeed
# faster than the limit allows. The notebook is checked BEFORE the slow password check, so a flood of guesses
# cannot be used to keep the server busy hashing passwords.
#
# Choices (all can be changed in config.py or by environment variables):
#   - only failed logins are written down; a good login clears that email's counter (not the IP's);
#   - an unknown email is counted exactly like a real one, with the same message, so this cannot reveal who has an account;
#   - the lock ends by itself when the oldest counted failure is older than the window;
#   - refused attempts are NOT written down, so a lock never grows longer than the window.
#   - only a keyed hash (HMAC) of the email or address is stored.
# Known trade-off: limiting by email lets someone lock a known email out on purpose for one window (see the README).
import hashlib
import hmac
import math
from datetime import datetime, timedelta, timezone

import sqlite3
from fastapi import Request

from app import config

KIND_EMAIL = "email"
KIND_IP = "ip"


def current_time() -> datetime:
    """Now in UTC. A separate function so tests can set the clock."""
    return datetime.now(timezone.utc)


def key_hash(kind: str, value: str) -> str:
    """A keyed hash, so the table never holds an email or an address in clear. Example: key_hash("email", "a@b.c") -> "9f2c..." """
    return hmac.new(config.JWT_SECRET_KEY.encode(), f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()


def client_ip(request: Request) -> str:
    """The address the request came from. X-Forwarded-For is believed only if LOGIN_TRUST_PROXY_HEADERS is on, and then
    only its LAST entry (added by our own proxy); anything a client writes earlier in the list is ignored."""
    if config.LOGIN_TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("x-forwarded-for", "")
        last = forwarded.split(",")[-1].strip()
        if last:
            return last
    return request.client.host if request.client else "unknown"


def window() -> timedelta:
    return timedelta(minutes=config.LOGIN_WINDOW_MINUTES)


def seconds_until_allowed(connection: sqlite3.Connection, email: str, ip: str) -> int:
    """0 if this login may be tried; otherwise how many seconds until it may (the longer of the email and IP waits)."""
    now = current_time()
    wait = max(
        seconds_to_wait(connection, KIND_EMAIL, email, config.LOGIN_MAX_FAILURES_PER_EMAIL, now),
        seconds_to_wait(connection, KIND_IP, ip, config.LOGIN_MAX_FAILURES_PER_IP, now),
    )
    return wait


def seconds_to_wait(connection: sqlite3.Connection, kind: str, value: str, limit: int, now: datetime) -> int:
    """Seconds until fewer than `limit` failures are still inside the window (0 if there already are)."""
    rows = connection.execute(
        "SELECT attempted_at FROM login_attempts WHERE kind = ? AND key_hash = ? AND attempted_at > ? ORDER BY attempted_at",
        (kind, key_hash(kind, value), (now - window()).isoformat()),
    ).fetchall()
    if len(rows) < limit:
        return 0
    # When the failure at this position expires, only limit - 1 remain and the next try is allowed.
    expires_at = datetime.fromisoformat(rows[len(rows) - limit]["attempted_at"]) + window()
    return max(1, math.ceil((expires_at - now).total_seconds()))


def record_failure(connection: sqlite3.Connection, email: str, ip: str) -> None:
    """Write down one wrong login (for the email and for the address), and tidy away notes older than the window."""
    now = current_time()
    with connection:
        connection.execute("DELETE FROM login_attempts WHERE attempted_at <= ?", ((now - window()).isoformat(),))
        connection.executemany(
            "INSERT INTO login_attempts (kind, key_hash, attempted_at) VALUES (?, ?, ?)",
            [(KIND_EMAIL, key_hash(KIND_EMAIL, email), now.isoformat()), (KIND_IP, key_hash(KIND_IP, ip), now.isoformat())],
        )


def clear_email_failures(connection: sqlite3.Connection, email: str) -> None:
    """A correct login forgives that email's earlier wrong guesses. The IP's count is kept (one good login must not
    wipe the record of an address that is guessing many other emails)."""
    with connection:
        connection.execute("DELETE FROM login_attempts WHERE kind = ? AND key_hash = ?", (KIND_EMAIL, key_hash(KIND_EMAIL, email)))


def too_many_attempts_message(seconds: int) -> str:
    minutes = max(1, math.ceil(seconds / 60))
    return f"Too many failed sign-in attempts. Please try again in {minutes} minute{'s' if minutes != 1 else ''}."
