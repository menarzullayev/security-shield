"""Compatibility alias: app.passwords is security_shield.modules.auth.domain.passwords."""

import sys

from security_shield.modules.auth.domain import passwords as _module

sys.modules[__name__] = _module
