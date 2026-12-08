"""Compatibility alias: app.network is security_shield.infrastructure.network.

Static type checkers read the public names from the star import; at run time the module
object itself is registered, so identity, monkeypatching and the old names are unchanged.
"""

import sys

from security_shield.infrastructure import network as _module
from security_shield.infrastructure.network import *  # noqa: F403  # shortcut: static names for type checkers
from security_shield.infrastructure.network import IPAddress as IPAddress
from security_shield.infrastructure.network import Network as Network
from security_shield.infrastructure.network import client_ip as client_ip
from security_shield.infrastructure.network import load_cors_origins as load_cors_origins
from security_shield.infrastructure.network import load_trusted_proxies as load_trusted_proxies

sys.modules[__name__] = _module
