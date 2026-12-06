# auth_routes.py: register, login, and "who am I".
#   POST /api/auth/register   create an account (public)
#   POST /api/auth/login      exchange email + password for a token (public)
#   GET  /api/auth/me         the signed-in user (needs a token)
import sqlite3

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app import config
from app.auth.dependencies import get_current_user
from app.auth.errors import AuthValidationError
from app.auth.passwords import get_dummy_hash, hash_password, verify_password
from app.auth.tokens import create_access_token
from app.auth.user_repository import EmailAlreadyRegisteredError, create_user, get_user_by_email
from app.auth.validation import normalize_email, validate_registration
from app.database import get_db
from app.models import User

router = APIRouter(prefix="/api/auth")

# The SAME message for a wrong email and a wrong password, so attackers cannot
# discover which emails are registered.
LOGIN_FAILED_MESSAGE = "Incorrect email or password."


class RegisterRequest(BaseModel):
    """Example: {"name": "Asha", "email": "asha@example.com", "password": "s3cret-pass"}"""

    name: str
    email: str
    password: str


class LoginRequest(BaseModel):
    """Example: {"email": "asha@example.com", "password": "s3cret-pass"}"""

    email: str
    password: str


def public_user(user: User) -> dict:
    """The parts of a user that are safe to send to the browser (never the password hash)."""
    return {"id": user.id, "name": user.name, "email": user.email, "created_at": user.created_at}


@router.post("/register", status_code=201)
def register(request: RegisterRequest, connection: sqlite3.Connection = Depends(get_db)) -> dict:
    """Create an account. Returns the new user (without any password data)."""
    try:
        name, email = validate_registration(request.name, request.email, request.password)
    except AuthValidationError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    try:
        user = create_user(connection, name, email, hash_password(request.password))
    except EmailAlreadyRegisteredError as error:
        raise HTTPException(status_code=409, detail="An account with this email already exists.") from error
    return public_user(user)


@router.post("/login")
def login(request: LoginRequest, connection: sqlite3.Connection = Depends(get_db)) -> dict:
    """Check email + password and return a token.

    Returns: {"access_token": "...", "token_type": "bearer", "expires_in": 3600, "user": {...}}
    """
    user = get_user_by_email(connection, normalize_email(request.email))

    # Always do one password check, even for unknown emails, so timing reveals nothing.
    stored_hash = user.password_hash if user else get_dummy_hash()
    password_is_correct = verify_password(request.password, stored_hash)

    if user is None or not password_is_correct:
        raise HTTPException(status_code=401, detail=LOGIN_FAILED_MESSAGE)

    return {
        "access_token": create_access_token(user.id),
        "token_type": "bearer",
        "expires_in": config.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": public_user(user),
    }


@router.get("/me")
def read_current_user(user: User = Depends(get_current_user)) -> dict:
    """Return the signed-in user. The browser calls this to restore a session."""
    return public_user(user)
