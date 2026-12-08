"""Compatibility alias: app.models is security_shield.infrastructure.persistence.models.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.infrastructure.database import Base as Base
from security_shield.infrastructure.persistence import models as _module
from security_shield.infrastructure.persistence.models import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.infrastructure.persistence.models import Admin as Admin
from security_shield.infrastructure.persistence.models import Blacklist as Blacklist
from security_shield.infrastructure.persistence.models import LoginLog as LoginLog
from security_shield.infrastructure.persistence.models import Setting as Setting

sys.modules[__name__] = _module
