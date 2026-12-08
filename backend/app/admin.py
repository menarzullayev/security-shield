"""Compatibility alias: app.admin is security_shield.presentation.api.admin."""

import sys

from security_shield.presentation.api import admin as _module

sys.modules[__name__] = _module
