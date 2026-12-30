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
#   - refused attempts are NOT written down, so a lock never grows longer than the window;
#   - the attempt is RESERVED (written down) in one locked database step BEFORE the slow password check, so a burst of
#     parallel guesses cannot all pass the count first; a correct login then gives its reservation back;
#   - IPv6 clients are counted by their /64 network (one client can own billions of addresses), and an IPv4-mapped
#     IPv6 address counts as the plain IPv4 address.
#   - only a keyed hash (HMAC) of the email or address is stored.
# Known trade-off: limiting by email lets someone lock a known email out on purpose for one window (see the README).
import hashlib
import hmac
import ipaddress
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


def normalise_ip(text: str) -> str | None:
    """The address as it is counted: IPv4 as is; IPv4-mapped IPv6 as plain IPv4; any other IPv6 as its /64 network.
    Not an IP address at all -> None.
    Examples: "203.0.113.9" -> "203.0.113.9"; "::ffff:203.0.113.9" -> "203.0.113.9"; "2001:db8:1:2:3:4:5:6" -> "2001:db8:1:2::/64"
    """
    try:
        address = ipaddress.ip_address(text.strip().split("%")[0])  # a "%eth0" zone suffix is not part of the address
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network((address, 64), strict=False))
    return str(address)


def client_ip(request: Request) -> str:
    """The address the request came from, normalised (see normalise_ip). X-Forwarded-For is believed only if
    LOGIN_TRUST_PROXY_HEADERS is on; then ALL its header lines are joined and only the LAST entry (added by our own
    proxy) is used. If that is not a valid IP address, or the header is missing, the connection's own address is used."""
    if config.LOGIN_TRUST_PROXY_HEADERS:
        joined = ",".join(request.headers.getlist("x-forwarded-for"))
        forwarded = normalise_ip(joined.split(",")[-1])
        if forwarded is not None:
            return forwarded
    host = request.client.host if request.client else "unknown"
    return normalise_ip(host) or host


def window() -> timedelta:
    return timedelta(minutes=config.LOGIN_WINDOW_MINUTES)


def reserve_attempt(connection: sqlite3.Connection, email: str, ip: str) -> tuple[int, int | None]:
    """Ask for one login try. Returns (seconds to wait, reservation id).

    (0, id): allowed, and the try is already written down (for the email and for the address). Not allowed: (seconds, None).
    Counting and writing happen inside ONE locked transaction (BEGIN IMMEDIATE), so parallel requests take turns and
    cannot all see "4 failures so far". A wrong password simply leaves the reservation in place; a correct one calls
    give_back_attempt().
    """
    now = current_time()
    connection.execute("BEGIN IMMEDIATE")  # takes the write lock now, so nobody else can count in between
    try:
        connection.execute("DELETE FROM login_attempts WHERE attempted_at <= ?", ((now - window()).isoformat(),))
        wait = max(
            seconds_to_wait(connection, KIND_EMAIL, email, config.LOGIN_MAX_FAILURES_PER_EMAIL, now),
            seconds_to_wait(connection, KIND_IP, ip, config.LOGIN_MAX_FAILURES_PER_IP, now),
        )
        if wait:
            connection.rollback()
            return wait, None
        connection.execute(
            "INSERT INTO login_attempts (kind, key_hash, attempted_at) VALUES (?, ?, ?)", (KIND_EMAIL, key_hash(KIND_EMAIL, email), now.isoformat())
        )
        ip_row = connection.execute(
            "INSERT INTO login_attempts (kind, key_hash, attempted_at) VALUES (?, ?, ?)", (KIND_IP, key_hash(KIND_IP, ip), now.isoformat())
        ).lastrowid
        connection.commit()
        return 0, ip_row
    except BaseException:
        connection.rollback()
        raise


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


def give_back_attempt(connection: sqlite3.Connection, email: str, ip_reservation: int | None) -> None:
    """A correct login: forgive that email's earlier wrong guesses and give back this try's IP reservation. The IP's other
    counted failures stay (one good login must not wipe the record of an address that is guessing many other emails)."""
    with connection:
        connection.execute("DELETE FROM login_attempts WHERE kind = ? AND key_hash = ?", (KIND_EMAIL, key_hash(KIND_EMAIL, email)))
        if ip_reservation is not None:
            connection.execute("DELETE FROM login_attempts WHERE id = ?", (ip_reservation,))


def too_many_attempts_message(seconds: int) -> str:
    minutes = max(1, math.ceil(seconds / 60))
    return f"Too many failed sign-in attempts. Please try again in {minutes} minute{'s' if minutes != 1 else ''}."
