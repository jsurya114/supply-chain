# auth_routes.py: register, login, refresh, logout, and "who am I".
#   POST /api/auth/register   create an account (public)
#   POST /api/auth/login      email + password -> day pass (JSON) + membership card (httpOnly cookie)
#   POST /api/auth/refresh    show the card (cookie) -> new day pass + new card
#   POST /api/auth/logout     cancel the card and clear the cookie
#   GET  /api/auth/me         the signed-in user (needs a day pass)
import sqlite3

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app import config
from app.auth.dependencies import get_current_user
from app.auth import login_limiter
from app.auth.errors import AuthValidationError, TokenError
from app.auth.passwords import get_dummy_hash, hash_password, verify_password
from app.auth.sessions import SessionTokens, end_session, refresh_session, start_session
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


def set_refresh_cookie(response: Response, refresh_token: str) -> None:
    """Hand over the membership card as a cookie the browser keeps safe.

    httponly: page JavaScript cannot read it (protects against script injection).
    samesite=strict: other websites cannot make the browser send it.
    path=/api/auth: the browser sends it ONLY to login/refresh/logout, never to scan requests.
    secure: https only (turned on with COOKIE_SECURE=true when hosted).
    """
    response.set_cookie(
        key=config.REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=config.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite="strict",
        path=config.REFRESH_COOKIE_PATH,
    )


def clear_refresh_cookie(response: Response) -> None:
    """Tell the browser to throw the card away. The path must match the one used to set it."""
    response.delete_cookie(
        key=config.REFRESH_COOKIE_NAME,
        path=config.REFRESH_COOKIE_PATH,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite="strict",
    )


def session_response_body(user: User, tokens: SessionTokens) -> dict:
    """The JSON a login or refresh returns: the day pass and the user. The card is NOT in here."""
    return {
        "access_token": tokens.access_token,
        "token_type": "bearer",
        "expires_in": config.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": public_user(user),
    }


@router.post("/login")
def login(
    request: LoginRequest, http_request: Request, response: Response, connection: sqlite3.Connection = Depends(get_db)
) -> dict:
    """Check email + password. Returns the day pass in JSON and sets the membership card cookie.

    Too many failed tries for this email, or from this address, get 429 with a Retry-After header, and the password is not
    even checked (a right password during a lockout is refused too).
    Returns: {"access_token": "...", "token_type": "bearer", "expires_in": 900, "user": {...}}
    """
    email = normalize_email(request.email)
    ip = login_limiter.client_ip(http_request)
    wait, ip_reservation = login_limiter.reserve_attempt(connection, email, ip)  # counts this try BEFORE the slow password check
    if wait:
        raise HTTPException(status_code=429, detail=login_limiter.too_many_attempts_message(wait), headers={"Retry-After": str(wait)})

    user = get_user_by_email(connection, email)

    # Always do one password check, even for unknown emails, so timing reveals nothing.
    stored_hash = user.password_hash if user else get_dummy_hash()
    password_is_correct = verify_password(request.password, stored_hash)

    if user is None or not password_is_correct:
        # the try was already written down by reserve_attempt, so a wrong or unknown email stays counted (nothing is revealed)
        raise HTTPException(status_code=401, detail=LOGIN_FAILED_MESSAGE)

    login_limiter.give_back_attempt(connection, email, ip_reservation)
    tokens = start_session(connection, user)
    set_refresh_cookie(response, tokens.refresh_token)
    return session_response_body(user, tokens)


@router.post("/refresh", response_model=None)
def refresh(
    connection: sqlite3.Connection = Depends(get_db),
    refresh_token: str | None = Cookie(default=None, alias=config.REFRESH_COOKIE_NAME),
):
    """Show the membership card (the cookie) and get a new day pass plus a new card.

    The old card is cancelled. If the card is unknown, expired or already used, the answer is
    401 and the cookie is cleared, so the browser stops trying and asks the user to sign in.
    """
    if not refresh_token:
        raise HTTPException(status_code=401, detail="You are not signed in. Please sign in first.")

    try:
        user, tokens = refresh_session(connection, refresh_token)
    except TokenError as error:
        failure = JSONResponse(status_code=401, content={"detail": str(error)}, headers={"WWW-Authenticate": "Bearer"})
        clear_refresh_cookie(failure)  # a returned response (unlike a raised error) can carry the cookie change
        return failure

    success = JSONResponse(content=session_response_body(user, tokens))
    set_refresh_cookie(success, tokens.refresh_token)
    return success


@router.post("/logout")
def logout(
    response: Response,
    connection: sqlite3.Connection = Depends(get_db),
    refresh_token: str | None = Cookie(default=None, alias=config.REFRESH_COOKIE_NAME),
) -> dict:
    """Really log out: the desk cancels the card (and its whole chain) and the cookie is cleared.

    Safe to call when already logged out. Any day pass already handed out simply runs
    out within ACCESS_TOKEN_EXPIRE_MINUTES.
    """
    end_session(connection, refresh_token)
    clear_refresh_cookie(response)
    return {"detail": "Logged out."}


@router.get("/me")
def read_current_user(user: User = Depends(get_current_user)) -> dict:
    """Return the signed-in user. The browser calls this to restore a session."""
    return public_user(user)
