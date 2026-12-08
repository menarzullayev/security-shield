"""Compatibility alias: app.crud is security_shield.infrastructure.persistence.crud.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.infrastructure.persistence import crud as _module
from security_shield.infrastructure.persistence import models as models
from security_shield.infrastructure.persistence.crud import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.infrastructure.persistence.crud import THRESHOLD_DEFAULT as THRESHOLD_DEFAULT
from security_shield.infrastructure.persistence.crud import (
    check_and_blacklist_ip as check_and_blacklist_ip,
)
from security_shield.infrastructure.persistence.crud import create_admin as create_admin
from security_shield.infrastructure.persistence.crud import create_login_log as create_login_log
from security_shield.infrastructure.persistence.crud import (
    get_admin_by_username as get_admin_by_username,
)
from security_shield.infrastructure.persistence.crud import get_all_admins as get_all_admins
from security_shield.infrastructure.persistence.crud import get_int_setting as get_int_setting
from security_shield.infrastructure.persistence.crud import get_setting as get_setting
from security_shield.infrastructure.persistence.crud import is_ip_blacklisted as is_ip_blacklisted
from security_shield.infrastructure.persistence.crud import (
    reset_failed_attempts as reset_failed_attempts,
)
from security_shield.infrastructure.persistence.crud import set_admin_password as set_admin_password
from security_shield.infrastructure.persistence.crud import set_setting as set_setting

sys.modules[__name__] = _module
