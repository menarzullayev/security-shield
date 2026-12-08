"""Compatibility alias: app.security is security_shield.modules.auth.application.tokens."""

import sys

from security_shield.modules.auth.application import tokens as _module

sys.modules[__name__] = _module
