import math
from datetime import UTC, datetime
from typing import Any

import jwt
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from security_shield.infrastructure import telegram as bot
from security_shield.infrastructure.database import get_db
from security_shield.infrastructure.persistence import crud, models
from security_shield.modules.auth.application import tokens as security
from security_shield.modules.blacklist.application.guard import (
    check_blacklist,
    record_failed_attempt,
)
from security_shield.presentation.api import schemas

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/login")


def get_current_admin(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> models.Admin:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, security.SECRET_KEY, algorithms=[security.ALGORITHM])
        username: str | None = payload.get("sub")
        if username is None:
            raise credentials_exception
    except Exception:
        raise credentials_exception

    admin_user = crud.get_admin_by_username(db, username=username)
    if admin_user is None:
        raise credentials_exception
    return admin_user


def require_acceptable_password(password: str) -> None:
    # Checked here, not in the schema: a schema error would echo the password back.
    problem = security.password_problem(password)
    if problem:
        raise HTTPException(status_code=422, detail=problem)


router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/stats", response_model=None)
def get_stats(
    db: Session = Depends(get_db), current_admin: models.Admin = Depends(get_current_admin)
) -> Any:
    today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    total_logs = db.query(models.LoginLog).filter(models.LoginLog.timestamp >= today).count()
    failed_logs = (
        db.query(models.LoginLog)
        .filter(models.LoginLog.timestamp >= today, models.LoginLog.status == "failed")
        .count()
    )
    blocked_ips = db.query(models.Blacklist).count()

    return {
        "today_total_logs": total_logs,
        "today_failed_logs": failed_logs,
        "total_blocked_ips": blocked_ips,
        "threshold": crud.get_int_setting(db, "threshold", crud.THRESHOLD_DEFAULT),
    }


@router.get("/logs", response_model=None)
def get_logs(
    page: int = 1,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_admin: models.Admin = Depends(get_current_admin),
) -> Any:
    logs_query = db.query(models.LoginLog).order_by(models.LoginLog.timestamp.desc())
    total = logs_query.count()
    logs = logs_query.offset((page - 1) * limit).limit(limit).all()

    return {
        "total": total,
        "page": page,
        "pages": math.ceil(total / limit) if total > 0 else 1,
        "data": logs,
    }


@router.get("/blacklist", response_model=None)
def get_blacklist(
    db: Session = Depends(get_db), current_admin: models.Admin = Depends(get_current_admin)
) -> Any:
    blacklist = db.query(models.Blacklist).order_by(models.Blacklist.created_at.desc()).all()
    return blacklist


@router.delete("/blacklist/{ip_address}", response_model=None)
def unblock_ip(
    ip_address: str,
    db: Session = Depends(get_db),
    current_admin: models.Admin = Depends(get_current_admin),
) -> Any:
    entry = db.query(models.Blacklist).filter(models.Blacklist.ip_address == ip_address).first()
    if not entry:
        raise HTTPException(status_code=404, detail="IP not found in blacklist")
    db.delete(entry)
    crud.reset_failed_attempts(db, ip_address)
    db.commit()
    return {"detail": "IP unblocked successfully"}


@router.post("/blacklist/{ip_address}", response_model=None)
def block_ip_manual(
    ip_address: str,
    reason: str = "Manual Admin Block",
    db: Session = Depends(get_db),
    current_admin: models.Admin = Depends(get_current_admin),
) -> Any:
    entry = db.query(models.Blacklist).filter(models.Blacklist.ip_address == ip_address).first()
    if entry:
        raise HTTPException(status_code=400, detail="IP already blacklisted")
    blacklist_obj = models.Blacklist(ip_address=ip_address, reason=reason)
    db.add(blacklist_obj)
    db.commit()
    return {"detail": "IP custom blocked successfully"}


@router.get("/settings", response_model=None)
def get_current_settings(
    db: Session = Depends(get_db), current_admin: models.Admin = Depends(get_current_admin)
) -> Any:
    return {
        "threshold": crud.get_int_setting(db, "threshold", crud.THRESHOLD_DEFAULT),
        "telegram_bot_token": crud.get_setting(db, "telegram_bot_token", ""),
        "telegram_chat_id": crud.get_setting(db, "telegram_chat_id", ""),
    }


@router.put("/settings", response_model=None)
def update_settings(
    settings: schemas.SettingsUpdate,
    db: Session = Depends(get_db),
    current_admin: models.Admin = Depends(get_current_admin),
) -> Any:
    if settings.threshold is not None:
        crud.set_setting(db, "threshold", str(settings.threshold))
    if settings.telegram_bot_token is not None:
        crud.set_setting(db, "telegram_bot_token", settings.telegram_bot_token)
    if settings.telegram_chat_id is not None:
        crud.set_setting(db, "telegram_chat_id", settings.telegram_chat_id)
    return {"detail": "Settings updated"}


@router.get("/users", response_model=None)
def get_admins(
    db: Session = Depends(get_db), current_admin: models.Admin = Depends(get_current_admin)
) -> Any:
    admins = crud.get_all_admins(db)
    return [{"id": a.id, "username": a.username} for a in admins]


@router.post("/users", response_model=None)
def add_admin(
    admin_data: schemas.AdminCreate,
    db: Session = Depends(get_db),
    current_admin: models.Admin = Depends(get_current_admin),
) -> Any:
    if not admin_data.username.strip() or len(admin_data.username) > schemas.MAX_USERNAME_CHARS:
        raise HTTPException(
            status_code=422, detail=f"Username must be 1 to {schemas.MAX_USERNAME_CHARS} characters"
        )
    if crud.get_admin_by_username(db, admin_data.username):
        raise HTTPException(status_code=400, detail="Username already exists")
    require_acceptable_password(admin_data.password)
    crud.create_admin(db, admin_data.username, admin_data.password)
    return {"detail": "Admin added successfully"}


@router.put("/password", response_model=None)
def change_own_password(
    change: schemas.PasswordChange,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_admin: models.Admin = Depends(get_current_admin),
    ip_address: str = Depends(check_blacklist),
) -> Any:
    if not security.verify_password(change.current_password, current_admin.hashed_password):
        # A stolen token must not allow unlimited guesses at the password.
        blocked_at = record_failed_attempt(
            db, ip_address, current_admin.username, request.headers.get("user-agent", "Unknown")
        )
        if blocked_at is not None:
            background_tasks.add_task(bot.send_telegram_alert, ip_address, blocked_at)
        # Not 401: the token is fine, and the panel logs out on 401.
        # Returned rather than raised, so that the background alert still runs.
        return JSONResponse(
            status_code=400,
            content={"detail": "Current password is incorrect"},
            background=background_tasks,
        )
    require_acceptable_password(change.new_password)
    if change.new_password == change.current_password:
        raise HTTPException(status_code=422, detail="New password must differ from the current one")
    crud.set_admin_password(db, current_admin, change.new_password)
    return {"detail": "Password changed"}
