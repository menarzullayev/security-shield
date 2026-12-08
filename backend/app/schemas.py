"""Compatibility alias: app.schemas is security_shield.presentation.api.schemas.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.presentation.api import schemas as _module
from security_shield.presentation.api.schemas import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.presentation.api.schemas import MAX_USERNAME_CHARS as MAX_USERNAME_CHARS
from security_shield.presentation.api.schemas import AdminCreate as AdminCreate
from security_shield.presentation.api.schemas import LoginRequest as LoginRequest
from security_shield.presentation.api.schemas import PasswordChange as PasswordChange
from security_shield.presentation.api.schemas import SettingsUpdate as SettingsUpdate
from security_shield.presentation.api.schemas import Token as Token

sys.modules[__name__] = _module
