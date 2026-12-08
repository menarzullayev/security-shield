"""Compatibility alias: app.main is security_shield.presentation.api.app."""

import sys

from security_shield.presentation.api import app as _module

sys.modules[__name__] = _module
