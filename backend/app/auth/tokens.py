# tokens.py: login tokens (JWT), the "wristband".
# A JWT is a small signed note: {"sub": "<user id>", "exp": <expiry time>}.
# Anyone can read it, but only our server (holding JWT_SECRET_KEY) can create or
# change it without the signature breaking.
from datetime import datetime, timedelta, timezone

import jwt

from app import config
from app.auth.errors import TokenError


def check_auth_configuration() -> None:
    """Stop the server from starting with a missing or weak secret.

    Raises RuntimeError with the fix. Called once at start-up.
    """
    if len(config.JWT_SECRET_KEY) < config.MIN_JWT_SECRET_LENGTH:
        raise RuntimeError(
            "JWT_SECRET_KEY is missing or too short. Create backend/.env from .env.example and set it with: "
            'python3 -c "import secrets; print(secrets.token_hex(32))"'
        )


def create_access_token(user_id: int) -> str:
    """Make a signed token for a user that expires after ACCESS_TOKEN_EXPIRE_MINUTES.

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
