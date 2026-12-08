from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from security_shield.infrastructure.persistence import models
from security_shield.modules.auth.application import tokens as security


def get_setting(db: Session, key: str, default: str = None) -> str:
    setting = db.query(models.Setting).filter(models.Setting.key == key).first()
    return setting.value if setting else default


def set_setting(db: Session, key: str, value: str):
    setting = db.query(models.Setting).filter(models.Setting.key == key).first()
    if setting:
        setting.value = str(value)
    else:
        setting = models.Setting(key=key, value=str(value))
        db.add(setting)
    db.commit()


# Default constants (fallback)
THRESHOLD_DEFAULT = 5


def get_admin_by_username(db: Session, username: str):
    return db.query(models.Admin).filter(models.Admin.username == username).first()


def get_all_admins(db: Session):
    return db.query(models.Admin).all()


def create_admin(db: Session, username: str, password: str):
    hashed_password = security.get_password_hash(password)
    admin = models.Admin(username=username, hashed_password=hashed_password)
    db.add(admin)
    db.commit()
    db.refresh(admin)
    return admin


def set_admin_password(db: Session, admin: models.Admin, password: str):
    admin.hashed_password = security.get_password_hash(password)
    db.commit()


def create_login_log(db: Session, ip_address: str, username: str, status: str, user_agent: str):
    log = models.LoginLog(
        ip_address=ip_address, username=username, status=status, user_agent=user_agent
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return log


def check_and_blacklist_ip(db: Session, ip_address: str):
    # Count failed attempts in the last hour
    time_limit = datetime.now(UTC) - timedelta(hours=1)
    failed_count = (
        db.query(models.LoginLog)
        .filter(
            models.LoginLog.ip_address == ip_address,
            models.LoginLog.status == "failed",
            models.LoginLog.timestamp >= time_limit,
        )
        .count()
    )

    threshold = int(get_setting(db, "threshold", THRESHOLD_DEFAULT))

    if failed_count >= threshold:
        # Avoid creating duplicate blacklist items
        existing = (
            db.query(models.Blacklist).filter(models.Blacklist.ip_address == ip_address).first()
        )
        if not existing:
            blacklist_obj = models.Blacklist(
                ip_address=ip_address, reason="Suspicious login activity (Brute-force)"
            )
            db.add(blacklist_obj)
            db.commit()
            return True
    return False


def is_ip_blacklisted(db: Session, ip_address: str) -> bool:
    blacklist_entry = (
        db.query(models.Blacklist).filter(models.Blacklist.ip_address == ip_address).first()
    )
    if blacklist_entry:
        if blacklist_entry.expires_at and blacklist_entry.expires_at.replace(
            tzinfo=UTC
        ) < datetime.now(UTC):
            db.delete(blacklist_entry)
            db.commit()
            return False
        return True
    return False


def reset_failed_attempts(db: Session, ip_address: str):
    db.query(models.LoginLog).filter(
        models.LoginLog.ip_address == ip_address, models.LoginLog.status == "failed"
    ).delete()
    db.commit()
