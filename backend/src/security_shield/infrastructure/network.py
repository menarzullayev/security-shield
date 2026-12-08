"""Which proxies may report the client address, and which browser origins may call the API."""

import ipaddress
import os
from collections.abc import Iterable
from urllib.parse import urlsplit

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _items(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def load_trusted_proxies() -> list[Network]:
    """TRUSTED_PROXIES: comma-separated IP addresses or CIDR ranges. Empty trusts nobody."""
    networks = []
    for item in _items(os.getenv("TRUSTED_PROXIES", "")):
        try:
            network = ipaddress.ip_network(item)
        except ValueError:
            raise RuntimeError(
                f"TRUSTED_PROXIES: {item!r} is not an IP address or CIDR range"
            ) from None
        if network.prefixlen == 0:
            raise RuntimeError(f"TRUSTED_PROXIES: {item!r} would trust every address")
        networks.append(network)
    return networks


def load_cors_origins() -> list[str]:
    """CORS_ALLOW_ORIGINS: comma-separated scheme://host[:port]. Empty allows no other origin."""
    origins = []
    for item in _items(os.getenv("CORS_ALLOW_ORIGINS", "")):
        origin = item.rstrip("/")
        parts = urlsplit(origin)
        if (
            parts.scheme not in ("http", "https")
            or not parts.netloc
            or "*" in origin
            or origin != f"{parts.scheme}://{parts.netloc}"
            or "@" in parts.netloc
        ):
            raise RuntimeError(
                f"CORS_ALLOW_ORIGINS: {item!r} is not an exact origin like https://admin.example.com"
            )
        origins.append(origin)
    return origins


def _parse(address: str) -> IPAddress | None:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def client_ip(peer: str, forwarded_for: Iterable[str], trusted: list[Network]) -> str:
    """The address to rate-limit and log.

    X-Forwarded-For counts only when the connection comes from a trusted proxy. It is read
    from the right, because a client can put anything on the left of what proxies append.
    """

    def is_trusted(ip: IPAddress | None) -> bool:
        return ip is not None and any(ip in network for network in trusted)

    if not is_trusted(_parse(peer)):
        return peer
    current = peer
    for hop in reversed(",".join(forwarded_for).split(",")):
        ip = _parse(hop.strip())
        if ip is None:
            break
        current = str(ip)
        if not is_trusted(ip):
            break
    return current
