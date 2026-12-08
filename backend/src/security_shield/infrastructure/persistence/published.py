"""Admins that still use the published default password (the one create_admin.py used to set).

Used at startup (the service refuses to start) and by reset_password.py. Passwords are never
logged; only admin names appear in messages.
"""

from collections.abc import Iterable

from sqlalchemy.orm import Session

from security_shield.infrastructure.persistence import models
from security_shield.modules.auth.domain import passwords

PUBLISHED_PASSWORD = "admin123"


def users_with_published_password(rows: Iterable[tuple[str, str]]) -> list[str]:
    """Names of the (username, hashed_password) rows whose hash is the published password."""
    return [name for name, hashed in rows if passwords.verify_password(PUBLISHED_PASSWORD, hashed)]


def check_no_published_passwords(db: Session) -> None:
    rows = db.query(models.Admin.username, models.Admin.hashed_password).order_by(models.Admin.id)
    names = users_with_published_password(rows.all())
    if names:
        raise RuntimeError(
            "\n".join(
                f"admin {name} uses the published default password; run backend/reset_password.py"
                for name in names
            )
        )
