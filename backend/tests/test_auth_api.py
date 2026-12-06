# test_auth_api.py: register, login, "me", and that the scan endpoints are locked.
import jwt
import pytest
from fastapi.testclient import TestClient

from app import config, scan_runner
from app.database import connect
from app.main import app
from tests.auth_helpers import register_and_get_headers, register_user, sign_in
from tests.conftest import TEST_JWT_SECRET
from tests.scoring_helpers import SAMPLE_FINDINGS, SAMPLE_LOCKFILE_TEXT


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(scan_runner, "find_vulnerabilities", lambda packages: SAMPLE_FINDINGS)
    monkeypatch.setattr(scan_runner, "add_epss_scores", lambda findings: None)
    with TestClient(app) as test_client:
        yield test_client


# ---------- register ----------

def test_register_creates_an_account_without_leaking_password_data(client: TestClient) -> None:
    response = register_user(client)
    assert response.status_code == 201
    body = response.json()
    assert (body["name"], body["email"]) == ("Asha", "asha@example.com")
    assert "password" not in str(body).lower()
    assert "hash" not in str(body).lower()


def test_only_the_bcrypt_hash_is_stored_never_the_password(client: TestClient) -> None:
    register_user(client, password="s3cret-pass")
    connection = connect()
    stored = connection.execute("SELECT password_hash FROM users").fetchone()["password_hash"]
    connection.close()
    assert stored != "s3cret-pass"
    assert stored.startswith("$2b$")


def test_email_is_saved_in_lowercase_and_a_different_case_counts_as_a_duplicate(client: TestClient) -> None:
    assert register_user(client, email="Asha@Example.COM").json()["email"] == "asha@example.com"
    duplicate = register_user(client, email="asha@example.com")
    assert duplicate.status_code == 409
    assert "already exists" in duplicate.json()["detail"]


@pytest.mark.parametrize(
    "form, message",
    [
        ({"name": "Asha", "email": "not-an-email", "password": "s3cret-pass"}, "valid email"),
        ({"name": "Asha", "email": "a@b", "password": "s3cret-pass"}, "valid email"),
        ({"name": "Asha", "email": "asha@example.com", "password": "short"}, "at least 8 characters"),
        ({"name": "Asha", "email": "asha@example.com", "password": "x" * 73}, "too long"),
        ({"name": "   ", "email": "asha@example.com", "password": "s3cret-pass"}, "enter your name"),
        ({"name": "A" * 101, "email": "asha@example.com", "password": "s3cret-pass"}, "at most 100"),
    ],
)
def test_bad_registration_forms_get_a_clear_400(client: TestClient, form: dict, message: str) -> None:
    response = client.post("/api/auth/register", json=form)
    assert response.status_code == 400
    assert message in response.json()["detail"]


def test_missing_fields_are_rejected(client: TestClient) -> None:
    assert client.post("/api/auth/register", json={"email": "asha@example.com"}).status_code == 422


# ---------- login ----------

def test_login_returns_a_token_and_the_user(client: TestClient) -> None:
    register_user(client)
    response = sign_in(client)
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 900  # 15 minutes
    assert body["user"]["email"] == "asha@example.com"
    assert jwt.decode(body["access_token"], TEST_JWT_SECRET, algorithms=["HS256"])["sub"] == str(body["user"]["id"])


def test_login_ignores_email_capitals_and_spaces(client: TestClient) -> None:
    register_user(client)
    assert sign_in(client, email="  ASHA@example.com ").status_code == 200


def test_wrong_password_and_unknown_email_give_the_same_answer(client: TestClient) -> None:
    register_user(client)
    wrong_password = sign_in(client, password="wrong-password")
    unknown_email = sign_in(client, email="nobody@example.com")
    assert wrong_password.status_code == unknown_email.status_code == 401
    assert wrong_password.json() == unknown_email.json() == {"detail": "Incorrect email or password."}


# ---------- me ----------

def test_me_returns_the_signed_in_user(client: TestClient) -> None:
    headers = register_and_get_headers(client)
    response = client.get("/api/auth/me", headers=headers)
    assert response.status_code == 200
    assert response.json()["email"] == "asha@example.com"


def test_me_without_a_token_is_401(client: TestClient) -> None:
    response = client.get("/api/auth/me")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize("header", ["Bearer garbage", "Bearer ", "Token abc", "abc"])
def test_me_with_a_bad_token_is_401(client: TestClient, header: str) -> None:
    assert client.get("/api/auth/me", headers={"Authorization": header}).status_code == 401


def test_an_expired_token_is_401_with_a_clear_message(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    register_user(client)
    monkeypatch.setattr(config, "ACCESS_TOKEN_EXPIRE_MINUTES", -1)
    token = sign_in(client).json()["access_token"]
    monkeypatch.setattr(config, "ACCESS_TOKEN_EXPIRE_MINUTES", 60)
    response = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    assert "expired" in response.json()["detail"]


def test_a_token_for_a_deleted_account_is_401(client: TestClient) -> None:
    headers = register_and_get_headers(client)
    connection = connect()
    connection.execute("DELETE FROM users")
    connection.commit()
    connection.close()
    assert client.get("/api/auth/me", headers=headers).status_code == 401


# ---------- scan endpoints are locked ----------

def test_all_three_scan_endpoints_need_a_token(client: TestClient) -> None:
    upload = client.post("/api/scan", files={"file": ("package-lock.json", SAMPLE_LOCKFILE_TEXT, "application/json")})
    github = client.post("/api/scan/github", json={"url": "https://github.com/lodash/lodash"})
    result = client.get("/api/scan/1")
    assert (upload.status_code, github.status_code, result.status_code) == (401, 401, 401)


def test_a_rejected_request_creates_no_scan(client: TestClient) -> None:
    client.post("/api/scan", files={"file": ("package-lock.json", SAMPLE_LOCKFILE_TEXT, "application/json")})
    connection = connect()
    assert connection.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"] == 0
    connection.close()


def test_a_user_can_read_their_own_scan(client: TestClient) -> None:
    headers = register_and_get_headers(client)
    scan_id = client.post(
        "/api/scan", headers=headers, files={"file": ("package-lock.json", SAMPLE_LOCKFILE_TEXT, "application/json")}
    ).json()["scan_id"]
    response = client.get(f"/api/scan/{scan_id}", headers=headers)
    assert response.status_code == 200
    assert response.json()["status"] == "completed"


def test_one_user_cannot_read_another_users_scan(client: TestClient) -> None:
    asha = register_and_get_headers(client, email="asha@example.com", name="Asha")
    ravi = register_and_get_headers(client, email="ravi@example.com", name="Ravi")
    scan_id = client.post(
        "/api/scan", headers=asha, files={"file": ("package-lock.json", SAMPLE_LOCKFILE_TEXT, "application/json")}
    ).json()["scan_id"]

    stolen = client.get(f"/api/scan/{scan_id}", headers=ravi)
    missing = client.get("/api/scan/9999", headers=ravi)

    assert stolen.status_code == 404
    assert stolen.json() == missing.json() == {"detail": "Scan not found."}  # indistinguishable from "does not exist"
    assert client.get(f"/api/scan/{scan_id}", headers=asha).status_code == 200  # the owner still can


def test_health_check_needs_no_token(client: TestClient) -> None:
    assert client.get("/api/health").status_code == 200
