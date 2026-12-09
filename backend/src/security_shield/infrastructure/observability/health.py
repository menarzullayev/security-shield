"""Health of this process for the heartbeat: the database answers a trivial query."""

import asyncio

from sqlalchemy import text

from security_shield.infrastructure.database import SessionLocal

DB_TIMEOUT_S = 2.0


def _select_one() -> bool:
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1")).fetchone()
    finally:
        db.close()
    return True


async def healthy() -> bool:
    """The query runs on a thread with a timeout: a hung database makes the process unhealthy."""
    try:
        return await asyncio.wait_for(asyncio.to_thread(_select_one), timeout=DB_TIMEOUT_S)
    except Exception:
        return False
