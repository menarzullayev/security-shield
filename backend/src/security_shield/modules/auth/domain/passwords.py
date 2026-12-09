"""Password rules and hashing. Needs no application settings, so maintenance scripts can use it.

Hashes come from the bcrypt library directly (decision 0008.95). Stored hashes are the $2b$ strings
passlib wrote before: bcrypt verifies them unchanged, so no migration and no password reset is needed.
"""

import bcrypt

MIN_PASSWORD_CHARS = 12
MAX_PASSWORD_BYTES = 72  # bcrypt limit


def _unhashable_reason(password: str) -> str | None:
    """Why bcrypt cannot take this string as it is, or None."""
    try:
        encoded = password.encode()
    except UnicodeEncodeError:
        return "Password contains invalid characters"
    if b"\x00" in encoded:
        return "Password contains invalid characters"
    if len(encoded) > MAX_PASSWORD_BYTES:
        return f"Password must be at most {MAX_PASSWORD_BYTES} bytes"
    return None


def password_problem(password: str) -> str | None:
    """Why this may not be set as a new password, or None. Never includes the password."""
    if len(password.strip()) < MIN_PASSWORD_CHARS:
        return f"Password must be at least {MIN_PASSWORD_CHARS} characters"
    return _unhashable_reason(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    # No stored password can be unhashable: new ones are checked before hashing.
    if _unhashable_reason(plain_password):
        return False
    try:
        return bcrypt.checkpw(plain_password.encode(), hashed_password.encode())
    except ValueError:
        return False  # not a bcrypt hash: the check fails instead of raising


def get_password_hash(password: str) -> str:
    # gensalt() defaults to 12 rounds and the $2b$ prefix, the same as the passlib hashes stored so far.
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
