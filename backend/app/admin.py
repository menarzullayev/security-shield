"""Compatibility alias: app.admin is security_shield.presentation.api.admin.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.infrastructure.database import get_db as get_db
from security_shield.infrastructure.persistence import crud as crud
from security_shield.infrastructure.persistence import models as models
from security_shield.modules.blacklist.application.guard import check_blacklist as check_blacklist
from security_shield.modules.blacklist.application.guard import (
    record_failed_attempt as record_failed_attempt,
)
from security_shield.presentation.api import admin as _module
from security_shield.presentation.api import schemas as schemas
from security_shield.presentation.api.admin import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.presentation.api.admin import add_admin as add_admin
from security_shield.presentation.api.admin import block_ip_manual as block_ip_manual
from security_shield.presentation.api.admin import change_own_password as change_own_password
from security_shield.presentation.api.admin import get_admins as get_admins
from security_shield.presentation.api.admin import get_blacklist as get_blacklist
from security_shield.presentation.api.admin import get_current_admin as get_current_admin
from security_shield.presentation.api.admin import get_current_settings as get_current_settings
from security_shield.presentation.api.admin import get_logs as get_logs
from security_shield.presentation.api.admin import get_stats as get_stats
from security_shield.presentation.api.admin import oauth2_scheme as oauth2_scheme
from security_shield.presentation.api.admin import (
    require_acceptable_password as require_acceptable_password,
)
from security_shield.presentation.api.admin import router as router
from security_shield.presentation.api.admin import unblock_ip as unblock_ip
from security_shield.presentation.api.admin import update_settings as update_settings

sys.modules[__name__] = _module
