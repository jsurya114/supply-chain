# validation.py: check the register form before anything is saved.
import re

from app import config
from app.auth.errors import AuthValidationError

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def normalize_email(email: str) -> str:
    """Lowercase and trim, so "Asha@Example.com " and "asha@example.com" are the same account.

    Example: normalize_email("  Asha@Example.com ") -> "asha@example.com"
    """
    return email.strip().lower()


def validate_registration(name: str, email: str, password: str) -> tuple[str, str]:
    """Check name, email and password. Returns (clean name, clean email).

    Raises AuthValidationError with a message the user can act on.
    Example: validate_registration(" Asha ", "Asha@Example.com", "s3cret-pass") -> ("Asha", "asha@example.com")
    """
    clean_name = name.strip()
    if not clean_name:
        raise AuthValidationError("Please enter your name.")
    if len(clean_name) > config.MAX_NAME_LENGTH:
        raise AuthValidationError(f"Name must be at most {config.MAX_NAME_LENGTH} characters.")

    clean_email = normalize_email(email)
    if len(clean_email) > config.MAX_EMAIL_LENGTH or not EMAIL_PATTERN.match(clean_email):
        raise AuthValidationError("Please enter a valid email address.")

    if len(password) < config.MIN_PASSWORD_LENGTH:
        raise AuthValidationError(f"Password must be at least {config.MIN_PASSWORD_LENGTH} characters.")
    if len(password.encode("utf-8")) > config.MAX_PASSWORD_BYTES:
        raise AuthValidationError(f"Password is too long (the limit is {config.MAX_PASSWORD_BYTES} bytes).")

    return clean_name, clean_email
