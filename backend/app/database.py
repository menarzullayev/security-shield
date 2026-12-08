"""Compatibility alias: app.database is security_shield.infrastructure.database.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.infrastructure import database as _module
from security_shield.infrastructure.database import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.infrastructure.database import (
    SQLALCHEMY_DATABASE_URL as SQLALCHEMY_DATABASE_URL,
)
from security_shield.infrastructure.database import Base as Base
from security_shield.infrastructure.database import SessionLocal as SessionLocal
from security_shield.infrastructure.database import engine as engine
from security_shield.infrastructure.database import get_db as get_db

sys.modules[__name__] = _module
