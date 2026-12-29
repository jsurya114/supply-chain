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
