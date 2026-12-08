"""Compatibility alias: app.main is security_shield.presentation.api.app.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.infrastructure import network as network
from security_shield.infrastructure.database import get_db as get_db
from security_shield.infrastructure.persistence import crud as crud
from security_shield.modules.blacklist.application.guard import check_blacklist as check_blacklist
from security_shield.modules.blacklist.application.guard import (
    record_failed_attempt as record_failed_attempt,
)
from security_shield.presentation.api import admin as admin
from security_shield.presentation.api import app as _module
from security_shield.presentation.api import schemas as schemas
from security_shield.presentation.api.app import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.presentation.api.app import app as app
from security_shield.presentation.api.app import health_check as health_check
from security_shield.presentation.api.app import logger as logger
from security_shield.presentation.api.app import login as login

sys.modules[__name__] = _module
