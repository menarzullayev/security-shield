"""Health of this process for the heartbeat: the database answers a trivial query."""

from sqlalchemy import text

from security_shield.infrastructure.database import SessionLocal


async def healthy() -> bool:
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1")).fetchone()
        finally:
            db.close()
    except Exception:
        return False
    return True
