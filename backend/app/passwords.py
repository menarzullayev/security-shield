"""Compatibility alias: app.passwords is security_shield.modules.auth.domain.passwords.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.modules.auth.domain import passwords as _module
from security_shield.modules.auth.domain.passwords import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.modules.auth.domain.passwords import MAX_PASSWORD_BYTES as MAX_PASSWORD_BYTES
from security_shield.modules.auth.domain.passwords import MIN_PASSWORD_CHARS as MIN_PASSWORD_CHARS
from security_shield.modules.auth.domain.passwords import get_password_hash as get_password_hash
from security_shield.modules.auth.domain.passwords import password_problem as password_problem
from security_shield.modules.auth.domain.passwords import pwd_context as pwd_context
from security_shield.modules.auth.domain.passwords import verify_password as verify_password

sys.modules[__name__] = _module
