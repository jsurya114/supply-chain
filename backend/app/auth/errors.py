# errors.py: friendly error types for authentication problems.


class AuthValidationError(Exception):
    """The register form has a problem the user can fix.

    Example message: "Password must be at least 8 characters."
    """


class TokenError(Exception):
    """The sign-in token is missing its proof, expired, or tampered with.

    Example message: "Your session has expired. Please sign in again."
    """
