# dependencies.py: the "who is this?" check that guards every protected route.
# Add `user = Depends(get_current_user)` to a route and FastAPI will:
#   1. read the "Authorization: Bearer <token>" header,
#   2. verify the token, 3. load the user, and answer 401 if anything is wrong.
import sqlite3

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.errors import TokenError
from app.auth.tokens import read_user_id_from_token
from app.auth.user_repository import get_user_by_id
from app.database import get_db
from app.models import User

bearer_scheme = HTTPBearer(auto_error=False)  # auto_error=False so WE choose the 401 message


def unauthorized(message: str) -> HTTPException:
    """A 401 response. The header tells clients to send a Bearer token."""
    return HTTPException(status_code=401, detail=message, headers={"WWW-Authenticate": "Bearer"})


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    connection: sqlite3.Connection = Depends(get_db),
) -> User:
    """Return the signed-in user, or raise 401.

    Example: a request with header "Authorization: Bearer eyJ..." for user 7 returns that User.
    """
    if credentials is None:
        raise unauthorized("You are not signed in. Please sign in first.")

    try:
        user_id = read_user_id_from_token(credentials.credentials)
    except TokenError as error:
        raise unauthorized(str(error)) from error

    user = get_user_by_id(connection, user_id)
    if user is None:  # the account was deleted after the token was issued
        raise unauthorized("Invalid sign-in token. Please sign in again.")
    return user
