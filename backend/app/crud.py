"""Compatibility alias: app.crud is security_shield.infrastructure.persistence.crud."""

import sys

from security_shield.infrastructure.persistence import crud as _module

sys.modules[__name__] = _module
