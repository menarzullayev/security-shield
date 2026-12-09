"""Stored passlib hashes keep verifying after the move to the bcrypt library (decision 0008.95).

The vectors were written by passlib 1.9.5 on bcrypt 3.2.0, the stack this change replaces.
The passwords are test strings, not secrets.
"""

import pytest

from security_shield.modules.auth.domain import passwords

PASSLIB_VECTORS = [
    ("correct horse 42", "$2b$12$mW8tWg2lZNlvWcIHLizLJe5N1fucrmfR.McIPD0w8BUJEHyhKTiZa"),
    ("é" * 36, "$2b$12$39S7IhJR7yVrWlX7ZjwtQeCG28hi/su1mMVCHuHgsCG9WLDhv3gg6"),
    ("p" * 72, "$2b$12$tRaYZtWyQM9.z4wY1c96p.X2OyqxIBqbOer2C3yyWx4Nis.LQ9PAe"),
]


@pytest.mark.parametrize(("password", "stored"), PASSLIB_VECTORS)
def test_passlib_hash_verifies_with_the_right_password(password: str, stored: str) -> None:
    assert passwords.verify_password(password, stored) is True


@pytest.mark.parametrize(("password", "stored"), PASSLIB_VECTORS)
def test_passlib_hash_rejects_a_wrong_password(password: str, stored: str) -> None:
    assert passwords.verify_password("wrong password 1", stored) is False


def test_new_hashes_are_2b_and_verify() -> None:
    stored = passwords.get_password_hash("correct horse 42")
    assert stored.startswith("$2b$12$")
    assert passwords.verify_password("correct horse 42", stored) is True
    assert passwords.verify_password("correct horse 43", stored) is False


def test_a_password_over_72_bytes_never_verifies() -> None:
    assert passwords.verify_password("p" * 73, PASSLIB_VECTORS[2][1]) is False


def test_a_malformed_stored_hash_fails_closed() -> None:
    assert passwords.verify_password("correct horse 42", "not-a-bcrypt-hash") is False


def test_a_password_with_nul_is_rejected() -> None:
    assert passwords.verify_password("correct\x00horse", PASSLIB_VECTORS[0][1]) is False
