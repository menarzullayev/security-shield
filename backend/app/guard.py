"""Compatibility alias: app.guard is security_shield.modules.blacklist.application.guard.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.infrastructure import network as network
from security_shield.infrastructure.database import get_db as get_db
from security_shield.infrastructure.persistence import crud as crud
from security_shield.modules.blacklist.application import guard as _module
from security_shield.modules.blacklist.application.guard import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.modules.blacklist.application.guard import check_blacklist as check_blacklist
from security_shield.modules.blacklist.application.guard import get_client_ip as get_client_ip
from security_shield.modules.blacklist.application.guard import logger as logger
from security_shield.modules.blacklist.application.guard import (
    record_failed_attempt as record_failed_attempt,
)

sys.modules[__name__] = _module
