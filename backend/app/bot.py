"""Compatibility alias: app.bot is security_shield.infrastructure.telegram."""

import sys

from security_shield.infrastructure import telegram as _module

sys.modules[__name__] = _module
