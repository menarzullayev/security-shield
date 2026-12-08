"""Compatibility alias: app.models is security_shield.infrastructure.persistence.models."""

import sys

from security_shield.infrastructure.persistence import models as _module

sys.modules[__name__] = _module
