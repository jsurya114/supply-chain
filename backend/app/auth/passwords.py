# passwords.py: password hashing with bcrypt (the "one-way scrambler").
# We store only the hash. bcrypt adds a random "salt" to every hash, so two users
# with the same password get different hashes, and it is deliberately slow so
# guessing millions of passwords is expensive.
from functools import lru_cache

import bcrypt

from app import config


def hash_password(password: str) -> str:
    """Scramble a password for storage.

    Example: hash_password("correct horse") -> "$2b$12$Qw3...". The same input gives
    a different result each time (random salt), so never compare hashes directly.
    """
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=config.BCRYPT_ROUNDS)).decode("utf-8")


def verify_password(password: str, stored_hash: str) -> bool:
    """Check a typed password against the stored hash.

    Example: verify_password("correct horse", hash_password("correct horse")) -> True
    """
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
    except ValueError:
        return False  # a damaged hash or an over-long password simply does not match


@lru_cache(maxsize=1)
def get_dummy_hash() -> str:
    """A fake hash used when the email does not exist.

    Why: if we answered instantly for unknown emails, the response time would reveal
    which emails are registered. Checking against a dummy hash takes the same time.
    """
    return hash_password("not-a-real-password")
