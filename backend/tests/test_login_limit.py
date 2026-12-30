# test_login_limit.py: Phase 2, Step 8. Failed-login limiting by email and by IP address, with a fake clock.
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import config
from app.auth import login_limiter
from app.database import connect
from app.main import app
from tests.auth_helpers import register_user

START = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
EMAIL = "asha@example.com"
RIGHT, WRONG = "s3cret-pass", "not-the-password"


class FakeClock:
    def __init__(self) -> None:
        self.now = START

    def advance(self, **keywords: int) -> None:
        self.now += timedelta(**keywords)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock()
    monkeypatch.setattr(login_limiter, "current_time", lambda: fake.now)
    return fake


@pytest.fixture
def client(clock: FakeClock):
    with TestClient(app) as test_client:
        register_user(test_client)
        yield test_client


def login(client: TestClient, password: str = WRONG, email: str = EMAIL, headers: dict | None = None):
    return client.post("/api/auth/login", json={"email": email, "password": password}, headers=headers or {})


def fail_times(client: TestClient, count: int, email: str = EMAIL) -> None:
    for _ in range(count):
        assert login(client, WRONG, email).status_code == 401


# ---------- per email ----------

def test_the_fifth_wrong_password_is_still_refused_normally_and_the_sixth_try_is_locked_out(client: TestClient) -> None:
    fail_times(client, config.LOGIN_MAX_FAILURES_PER_EMAIL)

    locked = login(client, WRONG)

    assert locked.status_code == 429
    assert locked.json()["detail"] == "Too many failed sign-in attempts. Please try again in 15 minutes."
    assert locked.headers["Retry-After"] == str(15 * 60)


def test_the_right_password_is_refused_too_during_a_lockout_and_gets_no_tokens(client: TestClient) -> None:
    fail_times(client, 5)

    response = login(client, RIGHT)

    assert response.status_code == 429 and "access_token" not in response.text
    assert "set-cookie" not in response.headers  # no session was started


def test_the_lock_ends_by_itself_when_the_window_has_passed(client: TestClient, clock: FakeClock) -> None:
    fail_times(client, 5)
    clock.advance(minutes=14, seconds=59)
    assert login(client, RIGHT).status_code == 429

    clock.advance(seconds=2)

    assert login(client, RIGHT).status_code == 200


def test_retry_after_counts_down_and_the_lock_ends_when_the_oldest_failure_expires(client: TestClient, clock: FakeClock) -> None:
    for _ in range(5):  # one failure a minute
        assert login(client, WRONG).status_code == 401
        clock.advance(minutes=1)
    # now t = +5 min; the oldest failure (t = 0) expires at +15 min
    locked = login(client, RIGHT)
    assert locked.status_code == 429 and locked.headers["Retry-After"] == str(10 * 60)
    assert "10 minutes" in locked.json()["detail"]

    clock.advance(minutes=10)  # the first failure is now older than the window: only 4 are left

    assert login(client, RIGHT).status_code == 200


def test_another_email_is_not_affected_by_one_emails_lockout(client: TestClient) -> None:
    register_user(client, email="ben@example.com", name="Ben")
    fail_times(client, 5)

    assert login(client, RIGHT, "ben@example.com").status_code == 200


def test_emails_are_compared_in_lowercase_and_trimmed(client: TestClient) -> None:
    for spelling in ("ASHA@example.com", " Asha@Example.com ", "asha@example.com", "ASHA@EXAMPLE.COM", "asha@example.com"):
        assert login(client, WRONG, spelling).status_code == 401

    assert login(client, RIGHT, "Asha@example.com").status_code == 429


def test_a_successful_login_clears_that_emails_failures(client: TestClient) -> None:
    fail_times(client, 4)
    assert login(client, RIGHT).status_code == 200

    fail_times(client, 4)  # four more are fine: the counter started again at zero

    assert login(client, RIGHT).status_code == 200


def test_an_unknown_email_is_limited_the_same_way_with_the_same_message(client: TestClient) -> None:
    fail_times(client, 5, email="nobody@example.com")
    unknown = login(client, WRONG, "nobody@example.com")
    fail_times(client, 5)
    known = login(client, WRONG)

    assert unknown.status_code == known.status_code == 429
    assert unknown.json() == known.json() and unknown.headers["Retry-After"] == known.headers["Retry-After"]  # nothing reveals who has an account


def test_a_refused_attempt_is_not_written_down_so_a_lock_never_grows_longer_than_the_window(client: TestClient) -> None:
    fail_times(client, 5)
    connection = connect()
    before = connection.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]

    for _ in range(10):
        assert login(client, WRONG).status_code == 429

    assert connection.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0] == before == 10  # 5 failures x (email row + ip row)
    connection.close()


# ---------- per IP ----------

def test_one_address_trying_many_emails_is_locked_out_at_the_ip_limit(client: TestClient) -> None:
    for number in range(config.LOGIN_MAX_FAILURES_PER_IP):
        assert login(client, WRONG, f"person{number}@example.com").status_code == 401  # each email stays under its own limit

    locked = login(client, RIGHT, EMAIL)  # a real user with the right password, from the same address

    assert locked.status_code == 429 and "Retry-After" in locked.headers


def test_a_good_login_does_not_wipe_the_ip_record(client: TestClient) -> None:
    for number in range(config.LOGIN_MAX_FAILURES_PER_IP - 1):
        assert login(client, WRONG, f"person{number}@example.com").status_code == 401
    assert login(client, RIGHT).status_code == 200  # a good login in between

    assert login(client, WRONG, "one-more@example.com").status_code == 401  # the 20th failure
    assert login(client, RIGHT).status_code == 429


def test_the_forwarded_for_header_is_ignored_by_default_so_it_cannot_be_used_to_dodge_the_ip_limit(client: TestClient) -> None:
    assert config.LOGIN_TRUST_PROXY_HEADERS is False
    for number in range(config.LOGIN_MAX_FAILURES_PER_IP):
        login(client, WRONG, f"person{number}@example.com", headers={"X-Forwarded-For": f"10.0.0.{number}"})

    assert login(client, RIGHT, headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 429


def test_with_a_trusted_proxy_the_last_forwarded_address_is_used_and_earlier_ones_are_ignored(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "LOGIN_TRUST_PROXY_HEADERS", True)
    for number in range(config.LOGIN_MAX_FAILURES_PER_IP):  # a client writes a different fake address first each time
        login(client, WRONG, f"person{number}@example.com", headers={"X-Forwarded-For": f"10.0.0.{number}, 198.51.100.7"})

    assert login(client, RIGHT, headers={"X-Forwarded-For": "10.9.9.9, 198.51.100.7"}).status_code == 429  # same real address
    assert login(client, RIGHT, headers={"X-Forwarded-For": "10.9.9.9, 198.51.100.8"}).status_code == 200  # a different one is fine


# ---------- settings ----------

def test_the_limits_and_the_window_can_be_changed(client: TestClient, clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "LOGIN_MAX_FAILURES_PER_EMAIL", 2)
    monkeypatch.setattr(config, "LOGIN_WINDOW_MINUTES", 1)
    fail_times(client, 2)

    locked = login(client, RIGHT)
    assert locked.status_code == 429 and locked.headers["Retry-After"] == "60" and "1 minute." in locked.json()["detail"]

    clock.advance(seconds=61)
    assert login(client, RIGHT).status_code == 200


def test_a_relaxed_ip_limit_lets_a_whole_lab_behind_one_address_sign_in(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "LOGIN_MAX_FAILURES_PER_IP", 500)
    for number in range(30):
        assert login(client, WRONG, f"student{number}@example.com").status_code == 401

    assert login(client, RIGHT).status_code == 200


def test_the_settings_are_read_from_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    assert (config.LOGIN_MAX_FAILURES_PER_EMAIL, config.LOGIN_MAX_FAILURES_PER_IP, config.LOGIN_WINDOW_MINUTES) == (5, 20, 15)  # the defaults
    monkeypatch.setenv("LOGIN_MAX_FAILURES_PER_EMAIL", "50")
    assert config.positive_int_from_environment("LOGIN_MAX_FAILURES_PER_EMAIL", 5) == 50
    monkeypatch.delenv("LOGIN_MAX_FAILURES_PER_EMAIL")
    assert config.positive_int_from_environment("LOGIN_MAX_FAILURES_PER_EMAIL", 5) == 5
    monkeypatch.setenv("LOGIN_MAX_FAILURES_PER_EMAIL", "  ")
    assert config.positive_int_from_environment("LOGIN_MAX_FAILURES_PER_EMAIL", 5) == 5


@pytest.mark.parametrize("bad", ["abc", "0", "-3", "1.5"])
def test_a_wrong_setting_stops_the_server_with_a_clear_message_instead_of_switching_the_limit_off(bad: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOGIN_WINDOW_MINUTES", bad)

    with pytest.raises(RuntimeError, match="LOGIN_WINDOW_MINUTES must be a whole number of 1 or more"):
        config.positive_int_from_environment("LOGIN_WINDOW_MINUTES", 15)


# ---------- what is stored ----------

def test_only_keyed_hashes_are_stored_never_an_email_or_an_address(client: TestClient) -> None:
    fail_times(client, 2)
    fail_times(client, 1, email="nobody@example.com")

    connection = connect()
    rows = connection.execute("SELECT kind, key_hash, attempted_at FROM login_attempts").fetchall()
    connection.close()

    assert {row["kind"] for row in rows} == {"email", "ip"} and len(rows) == 6
    text = " ".join(f"{row['key_hash']} {row['kind']}" for row in rows)
    assert "asha" not in text and "nobody" not in text and "testclient" not in text
    assert all(len(row["key_hash"]) == 64 for row in rows)


def test_old_failures_are_tidied_away_when_a_new_one_is_written(client: TestClient, clock: FakeClock) -> None:
    fail_times(client, 3)
    clock.advance(minutes=16)

    fail_times(client, 1)

    connection = connect()
    assert connection.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0] == 2  # only the new failure (email row + ip row)
    connection.close()


def test_registering_and_refreshing_are_not_affected_by_a_login_lockout(client: TestClient) -> None:
    fail_times(client, 5)

    assert register_user(client, email="new@example.com", name="New").status_code == 201
    assert client.post("/api/auth/refresh").status_code == 401  # no cookie: the normal answer, not 429


# ---------- review follow-ups: parallel tries, forwarded header lines, IPv6 ----------

def test_parallel_wrong_guesses_cannot_all_pass_the_count_before_any_is_written_down(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Each request reserves its try in one locked step BEFORE the slow password check, so at most 5 reach the check."""
    import threading
    import time
    from app.auth import auth_routes

    checks: list[int] = []
    real_verify = auth_routes.verify_password

    def slow_verify(password: str, stored_hash: str) -> bool:
        checks.append(1)
        time.sleep(0.3)  # long enough for every other request to arrive while this one is "checking"
        return real_verify(password, stored_hash)

    monkeypatch.setattr(auth_routes, "verify_password", slow_verify)
    statuses: list[int] = []

    def attempt() -> None:
        statuses.append(login(client, WRONG).status_code)

    threads = [threading.Thread(target=attempt) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(checks) == 5 and sorted(statuses) == [401] * 5 + [429] * 7


def test_reserve_attempt_from_many_connections_at_once_hands_out_exactly_the_limit() -> None:
    import threading

    granted: list[int] = []

    def reserve() -> None:
        connection = connect()
        try:
            wait, _ = login_limiter.reserve_attempt(connection, EMAIL, "203.0.113.5")
            if wait == 0:
                granted.append(1)
        finally:
            connection.close()

    threads = [threading.Thread(target=reserve) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(granted) == config.LOGIN_MAX_FAILURES_PER_EMAIL


def test_a_correct_login_gives_its_own_ip_reservation_back_but_not_the_other_ip_failures(client: TestClient) -> None:
    fail_times(client, 2)
    assert login(client, RIGHT).status_code == 200
    connection = connect()
    rows = connection.execute("SELECT kind FROM login_attempts").fetchall()
    connection.close()

    assert [row["kind"] for row in rows] == ["ip", "ip"]  # the 2 earlier IP failures stay; the email's rows and this try's IP row are gone


def forwarded_request(*lines: str, host: str = "198.51.100.1"):
    from starlette.requests import Request

    headers = [(b"x-forwarded-for", line.encode()) for line in lines]
    return Request({"type": "http", "headers": headers, "client": (host, 1234)})


def test_with_a_trusted_proxy_all_forwarded_header_lines_are_joined_and_the_last_entry_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "LOGIN_TRUST_PROXY_HEADERS", True)

    request = forwarded_request("10.1.1.1, 10.2.2.2", "198.51.100.7")  # two separate header lines

    assert login_limiter.client_ip(request) == "198.51.100.7"


@pytest.mark.parametrize("bad", ["not-an-ip", "999.1.1.1", "", " , "])
def test_a_forwarded_entry_that_is_not_an_ip_address_falls_back_to_the_connection_address(bad: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "LOGIN_TRUST_PROXY_HEADERS", True)

    assert login_limiter.client_ip(forwarded_request(bad)) == "198.51.100.1"


def test_without_a_header_a_trusted_proxy_setting_still_uses_the_connection_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "LOGIN_TRUST_PROXY_HEADERS", True)

    assert login_limiter.client_ip(forwarded_request()) == "198.51.100.1"


@pytest.mark.parametrize(
    "address, counted_as",
    [
        ("203.0.113.9", "203.0.113.9"),
        ("::ffff:203.0.113.9", "203.0.113.9"),                      # IPv4 wearing an IPv6 coat is the same client
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),  # same /64, so the same client
        ("2001:db8:1:3::1", "2001:db8:1:3::/64"),                   # another /64 is another client
        ("fe80::1%eth0", "fe80::/64"),
        ("testclient", None),
    ],
)
def test_addresses_are_counted_as_ipv4_or_as_an_ipv6_64_network(address: str, counted_as: str | None) -> None:
    assert login_limiter.normalise_ip(address) == counted_as


def test_one_ipv6_client_rotating_inside_its_64_network_hits_the_ip_limit(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "LOGIN_TRUST_PROXY_HEADERS", True)
    for number in range(config.LOGIN_MAX_FAILURES_PER_IP):
        login(client, WRONG, f"person{number}@example.com", headers={"X-Forwarded-For": f"2001:db8:1:2::{number + 1:x}"})

    assert login(client, RIGHT, headers={"X-Forwarded-For": "2001:db8:1:2:dead:beef::1"}).status_code == 429
    assert login(client, RIGHT, headers={"X-Forwarded-For": "2001:db8:1:99::1"}).status_code == 200  # a different /64 is fine
