"""Compatibility alias: app.database is security_shield.infrastructure.database."""

import sys

from security_shield.infrastructure import database as _module

sys.modules[__name__] = _module
