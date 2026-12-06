# test_tokens.py: the "wristband" must work when genuine and fail when expired, forged or changed.
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app import config
from app.auth.errors import TokenError
from app.auth.tokens import check_auth_configuration, create_access_token, read_user_id_from_token
from tests.conftest import TEST_JWT_SECRET


def make_token(payload: dict, key: str | None = TEST_JWT_SECRET, algorithm: str = "HS256") -> str:
    return jwt.encode(payload, key, algorithm=algorithm)


def future(minutes: int = 10) -> datetime:
    return datetime.now(timezone.utc) + timedelta(minutes=minutes)


def test_a_fresh_token_gives_back_the_user_id() -> None:
    assert read_user_id_from_token(create_access_token(7)) == 7


def test_the_day_pass_carries_an_expiry_fifteen_minutes_ahead() -> None:
    payload = jwt.decode(create_access_token(7), TEST_JWT_SECRET, algorithms=["HS256"])
    seconds_left = payload["exp"] - datetime.now(timezone.utc).timestamp()
    assert 800 < seconds_left <= 900  # 15 minutes


def test_an_expired_token_is_rejected_with_a_clear_message(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "ACCESS_TOKEN_EXPIRE_MINUTES", -1)
    with pytest.raises(TokenError, match="session has expired"):
        read_user_id_from_token(create_access_token(7))


def test_a_token_changed_after_signing_is_rejected() -> None:
    header, payload, signature = create_access_token(7).split(".")
    forged_payload = jwt.utils.base64url_encode(b'{"sub":"1","exp":9999999999}').decode()
    with pytest.raises(TokenError, match="Invalid sign-in token"):
        read_user_id_from_token(f"{header}.{forged_payload}.{signature}")


def test_a_token_signed_with_another_secret_is_rejected() -> None:
    token = make_token({"sub": "7", "exp": future()}, key="a-completely-different-secret-key-123456")
    with pytest.raises(TokenError, match="Invalid sign-in token"):
        read_user_id_from_token(token)


def test_a_token_with_no_signature_at_all_is_rejected() -> None:
    token = jwt.encode({"sub": "7", "exp": future()}, key=None, algorithm="none")
    with pytest.raises(TokenError, match="Invalid sign-in token"):
        read_user_id_from_token(token)


def test_a_token_using_a_different_algorithm_is_rejected() -> None:
    token = make_token({"sub": "7", "exp": future()}, algorithm="HS512")
    with pytest.raises(TokenError, match="Invalid sign-in token"):
        read_user_id_from_token(token)


@pytest.mark.parametrize("payload", [{"exp": 9999999999}, {"sub": "7"}, {"sub": "not-a-number", "exp": 9999999999}])
def test_a_token_missing_its_user_or_expiry_is_rejected(payload: dict) -> None:
    if "exp" in payload and payload["exp"] == 9999999999:
        payload = {**payload, "exp": future()}
    with pytest.raises(TokenError):
        read_user_id_from_token(make_token(payload))


@pytest.mark.parametrize("garbage", ["", "abc", "a.b.c", "Bearer xyz"])
def test_garbage_is_rejected(garbage: str) -> None:
    with pytest.raises(TokenError):
        read_user_id_from_token(garbage)


@pytest.mark.parametrize("secret", ["", "too-short"])
def test_the_server_refuses_a_missing_or_weak_secret(monkeypatch: pytest.MonkeyPatch, secret: str) -> None:
    monkeypatch.setattr(config, "JWT_SECRET_KEY", secret)
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        check_auth_configuration()
    with pytest.raises(RuntimeError):
        create_access_token(1)


@pytest.mark.parametrize("origin", ["*", "", "localhost:5173"])
def test_the_server_refuses_a_wildcard_or_malformed_cors_origin(monkeypatch: pytest.MonkeyPatch, origin: str) -> None:
    monkeypatch.setattr(config, "FRONTEND_ORIGIN", origin)
    with pytest.raises(RuntimeError, match="FRONTEND_ORIGIN"):
        check_auth_configuration()
