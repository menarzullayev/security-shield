"""Brute-force protection shared by every endpoint that checks a password."""

import logging

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from security_shield.infrastructure import network
from security_shield.infrastructure.database import get_db
from security_shield.infrastructure.persistence import crud

logger = logging.getLogger(__name__)


def get_client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    return network.client_ip(
        peer, request.headers.getlist("x-forwarded-for"), request.app.state.trusted_proxies
    )


def check_blacklist(request: Request, db: Session = Depends(get_db)) -> str:
    ip_address = get_client_ip(request)
    if crud.is_ip_blacklisted(db, ip_address):
        logger.warning(f"Blocked IP attempted access: {ip_address}")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="IP address is permanently or temporarily blocked",
        )
    return ip_address


def record_failed_attempt(
    db: Session, ip_address: str, username: str, user_agent: str
) -> int | None:
    """Log a wrong password. Returns the threshold if this attempt got the address blocked."""
    crud.create_login_log(db, ip_address, username, "failed", user_agent)
    if not crud.check_and_blacklist_ip(db, ip_address):
        return None
    logger.critical(f"IP BLOCKED due to brute-force: {ip_address}")
    return int(crud.get_setting(db, "threshold", crud.THRESHOLD_DEFAULT))
