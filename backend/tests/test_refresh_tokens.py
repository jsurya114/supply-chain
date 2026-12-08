# test_refresh_tokens.py: the gym's day pass (access token, 15 min) and membership card
# (refresh token, 7 days, httpOnly cookie). Tests follow the story in sessions.py:
# log in, refresh (card swapped), reuse of an old card, logout, clean-up of expired cards.
import hashlib

import pytest
from fastapi.testclient import TestClient

from app import config
from app.auth.refresh_tokens import generate_refresh_token, hash_refresh_token
from app.auth.tokens import read_user_id_from_token
from app.database import connect
from app.main import app
from tests.auth_helpers import register_user, sign_in

COOKIE = config.REFRESH_COOKIE_NAME


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def logged_in_client(client: TestClient) -> TestClient:
    register_user(client)
    assert sign_in(client).status_code == 200
    return client


def card(client: TestClient) -> str | None:
    """The membership card the browser (the test client's cookie jar) currently holds."""
    return client.cookies.get(COOKIE)


def rows(query: str, *args) -> list:
    connection = connect()
    try:
        return connection.execute(query, args).fetchall()
    finally:
        connection.close()


# ---------- the card (refresh token) itself ----------

def test_cards_are_random_and_long() -> None:
    assert generate_refresh_token() != generate_refresh_token()
    assert len(generate_refresh_token()) >= 43  # 32 random bytes


def test_the_fingerprint_is_sha256_and_never_the_card_itself() -> None:
    assert hash_refresh_token("abc") == hashlib.sha256(b"abc").hexdigest()
    assert hash_refresh_token("abc") != "abc"


# ---------- login ----------

def test_login_sets_the_card_as_a_locked_down_cookie(client: TestClient) -> None:
    register_user(client)
    response = sign_in(client)
    cookie_header = response.headers["set-cookie"].lower()
    assert cookie_header.startswith(f"{COOKIE}=")
    assert "httponly" in cookie_header                 # page JavaScript cannot read it
    assert "samesite=strict" in cookie_header          # other websites cannot trigger it
    assert "path=/api/auth" in cookie_header           # only sent to the auth endpoints
    assert f"max-age={7 * 24 * 60 * 60}" in cookie_header
    assert "secure" not in cookie_header               # off by default so http://localhost works


def test_the_cookie_is_https_only_when_cookie_secure_is_on(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "COOKIE_SECURE", True)
    register_user(client)
    assert "secure" in sign_in(client).headers["set-cookie"].lower()


def test_the_card_is_never_in_the_json_body(client: TestClient) -> None:
    register_user(client)
    response = sign_in(client)
    assert set(response.json()) == {"access_token", "token_type", "expires_in", "user"}
    assert card(client) not in response.text


def test_the_database_stores_only_the_fingerprint(client: TestClient) -> None:
    logged_in_client(client)
    stored = rows("SELECT token_hash FROM refresh_tokens")
    assert [row["token_hash"] for row in stored] == [hash_refresh_token(card(client))]
    assert card(client) not in str(rows("SELECT * FROM refresh_tokens")[0][:])


# ---------- the cookie is only sent to /api/auth ----------

def test_the_browser_sends_the_cookie_to_auth_urls_but_not_to_scan_urls(client: TestClient) -> None:
    logged_in_client(client)
    to_auth = client.post("/api/auth/refresh")
    to_scan = client.get("/api/scan/1")
    assert "cookie" in to_auth.request.headers
    assert "cookie" not in to_scan.request.headers


def test_the_cookie_alone_does_not_open_scan_endpoints(client: TestClient) -> None:
    logged_in_client(client)
    assert client.get("/api/scan/1").status_code == 401  # needs the day pass in the Authorization header


# ---------- refresh ----------

def test_refresh_gives_a_new_day_pass_and_a_new_card(client: TestClient) -> None:
    logged_in_client(client)
    old_card = card(client)

    response = client.post("/api/auth/refresh")

    assert response.status_code == 200
    body = response.json()
    assert read_user_id_from_token(body["access_token"]) == body["user"]["id"]
    assert body["expires_in"] == 900
    assert card(client) != old_card  # rotation: the card was swapped
    assert old_card not in response.text and card(client) not in response.text


def test_the_cards_can_be_swapped_again_and_again(client: TestClient) -> None:
    logged_in_client(client)
    for _ in range(4):
        assert client.post("/api/auth/refresh").status_code == 200


def test_the_new_day_pass_really_works(client: TestClient) -> None:
    logged_in_client(client)
    token = client.post("/api/auth/refresh").json()["access_token"]
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_refresh_without_a_card_is_401(client: TestClient) -> None:
    assert client.post("/api/auth/refresh").status_code == 401


def test_refresh_with_a_made_up_card_is_401_and_clears_the_cookie(client: TestClient) -> None:
    client.cookies.set(COOKIE, "made-up-card", path="/api/auth")
    response = client.post("/api/auth/refresh")
    assert response.status_code == 401
    assert response.json()["detail"] == "Your session has expired. Please sign in again."
    assert "max-age=0" in response.headers["set-cookie"].lower()


def test_an_expired_card_is_rejected(client: TestClient) -> None:
    logged_in_client(client)
    connection = connect()  # pretend 7 days have passed: age the card in the database
    connection.execute("UPDATE refresh_tokens SET expires_at = '2000-01-01T00:00:00+00:00'")
    connection.commit()
    connection.close()

    response = client.post("/api/auth/refresh")

    assert response.status_code == 401
    assert response.json()["detail"] == "Your session has expired. Please sign in again."


def test_a_deleted_account_cannot_refresh(client: TestClient) -> None:
    logged_in_client(client)
    connection = connect()
    connection.execute("DELETE FROM users")
    connection.commit()
    connection.close()
    assert client.post("/api/auth/refresh").status_code == 401
    assert rows("SELECT * FROM refresh_tokens") == []  # cards were removed with the account


# ---------- reuse detection ----------

def age_the_swaps() -> None:
    """Pretend the grace window has passed since every card swap."""
    connection = connect()
    connection.execute("UPDATE refresh_tokens SET rotated_at = '2000-01-01T00:00:00+00:00' WHERE rotated_at IS NOT NULL")
    connection.commit()
    connection.close()


def show_card(client: TestClient, value: str):
    """Put a particular card in the cookie jar and ask for a refresh."""
    client.cookies.clear()
    client.cookies.set(COOKIE, value, path="/api/auth")
    return client.post("/api/auth/refresh")


def test_a_second_tab_using_the_just_swapped_card_is_let_in(client: TestClient) -> None:
    logged_in_client(client)
    shared_card = card(client)                            # both tabs hold this card
    assert client.post("/api/auth/refresh").status_code == 200   # tab 1 swaps it
    first_tabs_card = card(client)

    assert show_card(client, shared_card).status_code == 200     # tab 2 arrives a moment later

    assert show_card(client, first_tabs_card).status_code == 200  # nothing was cancelled


def test_a_logged_out_card_stays_dead_even_inside_the_grace_window(client: TestClient) -> None:
    logged_in_client(client)
    just_swapped_card = card(client)
    client.post("/api/auth/refresh")
    newest_card = card(client)
    client.post("/api/auth/logout")                       # a moment later, still within the window

    assert show_card(client, just_swapped_card).status_code == 401
    assert show_card(client, newest_card).status_code == 401

def test_showing_an_old_card_again_is_refused_and_cancels_the_whole_chain(client: TestClient) -> None:
    logged_in_client(client)
    stolen_old_card = card(client)
    client.post("/api/auth/refresh")                      # the real user swaps the card
    newest_card = card(client)
    age_the_swaps()                                       # time passes: the grace window is over

    client.cookies.set(COOKIE, stolen_old_card, path="/api/auth")   # a thief shows the OLD card
    assert client.post("/api/auth/refresh").status_code == 401

    client.cookies.set(COOKIE, newest_card, path="/api/auth")       # now even the real user's newest card is dead
    assert client.post("/api/auth/refresh").status_code == 401


def test_two_logins_are_independent_chains(client: TestClient) -> None:
    register_user(client)
    sign_in(client)
    laptop_card = card(client)
    sign_in(client)                                       # a second login (e.g. a phone)
    phone_card = card(client)
    assert laptop_card != phone_card

    client.cookies.set(COOKIE, laptop_card, path="/api/auth")
    client.post("/api/auth/refresh")                      # laptop swaps its card
    age_the_swaps()
    client.cookies.set(COOKIE, laptop_card, path="/api/auth")
    client.post("/api/auth/refresh")                      # old laptop card reused -> laptop chain cancelled

    client.cookies.set(COOKIE, phone_card, path="/api/auth")
    assert client.post("/api/auth/refresh").status_code == 200  # the phone is unaffected


# ---------- logout ----------

def test_logout_cancels_the_card_for_good(client: TestClient) -> None:
    logged_in_client(client)
    old_card = card(client)

    response = client.post("/api/auth/logout")
    assert response.status_code == 200
    assert "max-age=0" in response.headers["set-cookie"].lower()  # cookie cleared in the browser
    assert card(client) is None

    client.cookies.set(COOKIE, old_card, path="/api/auth")        # a thief with a copy of the card
    assert client.post("/api/auth/refresh").status_code == 401


def test_logout_when_not_signed_in_is_harmless(client: TestClient) -> None:
    assert client.post("/api/auth/logout").status_code == 200


def test_logout_cancels_cards_from_earlier_refreshes_too(client: TestClient) -> None:
    logged_in_client(client)
    client.post("/api/auth/refresh")
    client.post("/api/auth/logout")
    assert all(row["revoked_at"] is not None for row in rows("SELECT revoked_at FROM refresh_tokens"))


# ---------- expired cards are cleaned up ----------

def insert_card(user_id: int, label: str, expires_at: str) -> None:
    connection = connect()
    connection.execute(
        "INSERT INTO refresh_tokens (user_id, token_hash, family_id, created_at, expires_at) VALUES (?, ?, 'old', 'x', ?)",
        (user_id, label, expires_at),
    )
    connection.commit()
    connection.close()


def test_expired_cards_are_deleted_when_someone_logs_in(client: TestClient) -> None:
    register_user(client)
    user_id = rows("SELECT id FROM users")[0]["id"]
    insert_card(user_id, "expired-1", "2000-01-01T00:00:00+00:00")
    insert_card(user_id, "still-valid", "2999-01-01T00:00:00+00:00")

    sign_in(client)

    hashes = {row["token_hash"] for row in rows("SELECT token_hash FROM refresh_tokens")}
    assert "expired-1" not in hashes
    assert "still-valid" in hashes


def test_expired_cards_are_deleted_when_someone_refreshes(client: TestClient) -> None:
    logged_in_client(client)
    user_id = rows("SELECT id FROM users")[0]["id"]
    insert_card(user_id, "expired-2", "2000-01-01T00:00:00+00:00")

    client.post("/api/auth/refresh")

    assert "expired-2" not in {row["token_hash"] for row in rows("SELECT token_hash FROM refresh_tokens")}


def test_the_table_does_not_grow_forever(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "REFRESH_TOKEN_EXPIRE_DAYS", -1)  # every card is born expired
    register_user(client)
    for _ in range(5):
        sign_in(client)
    assert len(rows("SELECT * FROM refresh_tokens")) == 1  # each login cleaned out the previous expired card


# ---------- CORS ----------

def test_cors_allows_the_exact_frontend_origin_with_credentials(client: TestClient) -> None:
    response = client.options(
        "/api/auth/refresh",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST"},
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert response.headers["access-control-allow-credentials"] == "true"


def test_cors_never_answers_with_a_wildcard_or_another_origin(client: TestClient) -> None:
    response = client.options(
        "/api/auth/refresh",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in response.headers
    assert response.headers.get("access-control-allow-origin") != "*"


def test_real_responses_carry_the_cors_headers_too(client: TestClient) -> None:
    register_user(client)
    response = client.post(
        "/api/auth/login",
        json={"email": "asha@example.com", "password": "s3cret-pass"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert response.headers["access-control-allow-credentials"] == "true"
