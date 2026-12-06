# tokens.py: the ACCESS token, the gym's short-lived DAY PASS (a JWT, valid 15 minutes).
# You show it at every door (every request). If someone steals it, it stops working soon.
# A JWT is a small signed note: {"sub": "<user id>", "exp": <expiry time>}.
# (The longer-lived membership card, the refresh token, lives in refresh_tokens.py.)
# Anyone can read it, but only our server (holding JWT_SECRET_KEY) can create or
# change it without the signature breaking.
from datetime import datetime, timedelta, timezone

import jwt

from app import config
from app.auth.errors import TokenError


def check_auth_configuration() -> None:
    """Stop the server from starting with a missing/weak secret or a wildcard CORS origin.

    Raises RuntimeError with the fix. Called once at start-up.
    """
    if config.FRONTEND_ORIGIN.strip() in ("", "*") or not config.FRONTEND_ORIGIN.startswith(("http://", "https://")):
        raise RuntimeError(
            "FRONTEND_ORIGIN must be the exact address of your website, like http://localhost:5173 (never *), "
            "because the refresh cookie is only allowed for that one origin."
        )
    if len(config.JWT_SECRET_KEY) < config.MIN_JWT_SECRET_LENGTH:
        raise RuntimeError(
            "JWT_SECRET_KEY is missing or too short. Create backend/.env from .env.example and set it with: "
            'python3 -c "import secrets; print(secrets.token_hex(32))"'
        )


def create_access_token(user_id: int) -> str:
    """Print a day pass for a user. It expires after ACCESS_TOKEN_EXPIRE_MINUTES (15).

    Example: create_access_token(7) -> "eyJhbGciOiJIUzI1NiIs..."
    """
    check_auth_configuration()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),  # "subject": whose wristband this is (JWT requires text)
        "iat": now,
        "exp": now + timedelta(minutes=config.ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, config.JWT_SECRET_KEY, algorithm=config.JWT_ALGORITHM)


def read_user_id_from_token(token: str) -> int:
    """Check a token and return the user id inside it.

    Raises TokenError (friendly message) if it is expired, forged, damaged or incomplete.
    We name the allowed algorithm ourselves: a token that claims "no signature needed"
    or a different algorithm is rejected.
    Example: read_user_id_from_token(create_access_token(7)) -> 7
    """
    check_auth_configuration()
    try:
        payload = jwt.decode(
            token,
            config.JWT_SECRET_KEY,
            algorithms=[config.JWT_ALGORITHM],
            options={"require": ["exp", "sub"]},
        )
        return int(payload["sub"])
    except jwt.ExpiredSignatureError as error:
        raise TokenError("Your session has expired. Please sign in again.") from error
    except (jwt.InvalidTokenError, ValueError) as error:
        raise TokenError("Invalid sign-in token. Please sign in again.") from error
