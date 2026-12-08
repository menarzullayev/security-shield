"""Compatibility alias: app.bot is security_shield.infrastructure.telegram.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.infrastructure import telegram as _module
from security_shield.infrastructure.database import SessionLocal as SessionLocal
from security_shield.infrastructure.persistence.crud import get_setting as get_setting
from security_shield.infrastructure.telegram import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.infrastructure.telegram import send_telegram_alert as send_telegram_alert

sys.modules[__name__] = _module
