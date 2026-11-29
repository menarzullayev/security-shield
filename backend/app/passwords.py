"""Password rules and hashing. Needs no application settings, so maintenance scripts can use it."""
from typing import Optional

from passlib.context import CryptContext

MIN_PASSWORD_CHARS = 12
MAX_PASSWORD_BYTES = 72  # bcrypt limit

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def _unhashable_reason(password: str) -> Optional[str]:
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


def password_problem(password: str) -> Optional[str]:
    """Why this may not be set as a new password, or None. Never includes the password."""
    if len(password.strip()) < MIN_PASSWORD_CHARS:
        return f"Password must be at least {MIN_PASSWORD_CHARS} characters"
    return _unhashable_reason(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    # No stored password can be unhashable: new ones are checked before hashing.
    if _unhashable_reason(plain_password):
        return False
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)
