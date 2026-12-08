"""Compatibility alias: app.network is security_shield.infrastructure.network."""

import sys

from security_shield.infrastructure import network as _module

sys.modules[__name__] = _module
