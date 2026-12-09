import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from security_shield.infrastructure import network
from security_shield.infrastructure import telegram as bot
from security_shield.infrastructure.database import SessionLocal, get_db
from security_shield.infrastructure.observability.context_asgi import RequestLogContext
from security_shield.infrastructure.observability.wiring import lifespan
from security_shield.infrastructure.persistence import crud
from security_shield.infrastructure.persistence.published import check_no_published_passwords
from security_shield.modules.auth.application import tokens as security
from security_shield.modules.blacklist.application.guard import (
    check_blacklist,
    record_failed_attempt,
)
from security_shield.presentation.api import admin, schemas

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    filename=os.getenv("LOG_FILE", "app.log"),
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def startup(app_: FastAPI) -> AsyncIterator[None]:
    # Refuse to start while an admin still has the published default password.
    with SessionLocal() as db:
        check_no_published_passwords(db)
    async with lifespan(app_):
        yield


app = FastAPI(title="Login Attack Detector API", lifespan=startup)
app.add_middleware(RequestLogContext)

app.include_router(admin.router)

# The API takes bearer tokens, not cookies, so no origin needs credentialed requests.
app.add_middleware(
    CORSMiddleware,
    allow_origins=network.load_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

app.state.trusted_proxies = network.load_trusted_proxies()


@app.post("/api/login", response_model=schemas.Token)
def login(
    login_data: schemas.LoginRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    ip_address: str = Depends(check_blacklist),
) -> dict[str, str]:
    # Refused here, not in the schema, so that the attempt is still logged and counted.
    username = login_data.username.encode(errors="replace").decode()
    acceptable = username == login_data.username and len(username) <= schemas.MAX_USERNAME_CHARS
    username = username[: schemas.MAX_USERNAME_CHARS]
    admin = crud.get_admin_by_username(db, username=username) if acceptable else None
    user_agent = request.headers.get("user-agent", "Unknown")

    if not admin or not security.verify_password(login_data.password, admin.hashed_password):
        blocked_at = record_failed_attempt(db, ip_address, username, user_agent)
        if blocked_at is not None:
            background_tasks.add_task(bot.send_telegram_alert, ip_address, blocked_at)
        raise HTTPException(status_code=401, detail="Incorrect username or password")

    crud.create_login_log(db, ip_address, username, "success", user_agent)
    crud.reset_failed_attempts(db, ip_address)
    access_token = security.create_access_token(data={"sub": admin.username})
    return {"access_token": access_token, "token_type": "bearer"}


@app.get("/api/health", response_model=None)
def health_check() -> dict[str, str]:
    return {"status": "ok"}
