"""Compatibility alias: app.guard is security_shield.modules.blacklist.application.guard."""

import sys

from security_shield.modules.blacklist.application import guard as _module

sys.modules[__name__] = _module
