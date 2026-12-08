"""Compatibility alias: app.schemas is security_shield.presentation.api.schemas."""

import sys

from security_shield.presentation.api import schemas as _module

sys.modules[__name__] = _module
