# test_passwords.py: bcrypt hashing behaves the way the "one-way scrambler" analogy says.
from app.auth.passwords import get_dummy_hash, hash_password, verify_password


def test_the_hash_is_not_the_password() -> None:
    hashed = hash_password("correct horse battery")
    assert hashed != "correct horse battery"
    assert "correct horse" not in hashed
    assert hashed.startswith("$2b$")  # bcrypt format


def test_correct_password_verifies_and_wrong_one_does_not() -> None:
    hashed = hash_password("correct horse battery")
    assert verify_password("correct horse battery", hashed) is True
    assert verify_password("Correct horse battery", hashed) is False
    assert verify_password("", hashed) is False


def test_same_password_gives_different_hashes_because_of_the_random_salt() -> None:
    assert hash_password("same-password") != hash_password("same-password")


def test_non_ascii_passwords_work() -> None:
    hashed = hash_password("pässwörd-密码")
    assert verify_password("pässwörd-密码", hashed) is True


def test_a_damaged_stored_hash_does_not_crash_it_just_fails() -> None:
    assert verify_password("anything", "not-a-bcrypt-hash") is False


def test_dummy_hash_never_matches_a_real_password() -> None:
    assert verify_password("anything-at-all", get_dummy_hash()) is False
