import os
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from dotenv import load_dotenv

# Re-exported: callers and tests use these names from app.security (F401 autofix removed them).
from security_shield.modules.auth.domain.passwords import get_password_hash as get_password_hash
from security_shield.modules.auth.domain.passwords import password_problem as password_problem
from security_shield.modules.auth.domain.passwords import verify_password as verify_password

MIN_SECRET_KEY_BYTES = 32
# Was the built-in fallback, so it is public to anyone who has read the source.
_PUBLISHED_SECRET_KEY = "super-secret-key-change-me_please_do_not_use_in_prod"


def load_secret_key() -> str:
    """Return the JWT signing key from the environment, or refuse to start."""
    key = os.getenv("SECRET_KEY", "")
    if not key.strip():
        problem = "is missing or empty"
    elif key.strip() == _PUBLISHED_SECRET_KEY:
        problem = "is the old default from the source code"
    elif len(key.strip().encode()) < MIN_SECRET_KEY_BYTES:
        problem = f"is shorter than {MIN_SECRET_KEY_BYTES} bytes"
    else:
        return key
    raise RuntimeError(
        f"SECRET_KEY {problem}. Generate one with: "
        'python -c "import secrets; print(secrets.token_urlsafe(48))"'
    )


load_dotenv()
SECRET_KEY = load_secret_key()
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30


def create_access_token(data: dict[str, Any]) -> str:
    to_encode = data.copy()
    expire = datetime.now(UTC) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt
