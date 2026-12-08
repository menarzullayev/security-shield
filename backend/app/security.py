"""Compatibility alias: app.security is security_shield.modules.auth.application.tokens.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.modules.auth.application import tokens as _module
from security_shield.modules.auth.application.tokens import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.modules.auth.application.tokens import (
    ACCESS_TOKEN_EXPIRE_MINUTES as ACCESS_TOKEN_EXPIRE_MINUTES,
)
from security_shield.modules.auth.application.tokens import ALGORITHM as ALGORITHM
from security_shield.modules.auth.application.tokens import (
    MIN_SECRET_KEY_BYTES as MIN_SECRET_KEY_BYTES,
)
from security_shield.modules.auth.application.tokens import SECRET_KEY as SECRET_KEY
from security_shield.modules.auth.application.tokens import (
    create_access_token as create_access_token,
)
from security_shield.modules.auth.application.tokens import load_secret_key as load_secret_key
from security_shield.modules.auth.domain.passwords import get_password_hash as get_password_hash
from security_shield.modules.auth.domain.passwords import password_problem as password_problem
from security_shield.modules.auth.domain.passwords import verify_password as verify_password

sys.modules[__name__] = _module
