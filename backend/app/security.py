from dotenv import load_dotenv
from passlib.context import CryptContext
from datetime import datetime, timedelta, timezone
import jwt
import os

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

MIN_SECRET_KEY_BYTES = 32
MAX_PASSWORD_BYTES = 72  # bcrypt limit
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

def password_too_long(password: str) -> bool:
    return len(password.encode()) > MAX_PASSWORD_BYTES

def verify_password(plain_password, hashed_password):
    # No stored password can be this long: new ones are rejected before hashing.
    if password_too_long(plain_password):
        return False
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt
