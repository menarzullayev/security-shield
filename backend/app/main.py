from fastapi import FastAPI, Depends, HTTPException, Request, status, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
import logging

from . import models, schemas, crud, security, bot, admin
from .database import engine, get_db

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", filename="app.log")
logger = logging.getLogger(__name__)

app = FastAPI(title="Login Attack Detector API")

app.include_router(admin.router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_client_ip(request: Request):
    if request.headers.get("X-Forwarded-For"):
        return request.headers.get("X-Forwarded-For").split(",")[0]
    return request.client.host

def check_blacklist(request: Request, db: Session = Depends(get_db)):
    ip_address = get_client_ip(request)
    if crud.is_ip_blacklisted(db, ip_address):
        logger.warning(f"Blocked IP attempted access: {ip_address}")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="IP address is permanently or temporarily blocked")
    return ip_address

@app.post("/api/login", response_model=schemas.Token)
def login(login_data: schemas.LoginRequest, request: Request, background_tasks: BackgroundTasks, db: Session = Depends(get_db), ip_address: str = Depends(check_blacklist)):
    admin = crud.get_admin_by_username(db, username=login_data.username)
    user_agent = request.headers.get("user-agent", "Unknown")
    
    if not admin or not security.verify_password(login_data.password, admin.hashed_password):
        crud.create_login_log(db, ip_address, login_data.username, "failed", user_agent)
        is_blocked = crud.check_and_blacklist_ip(db, ip_address)
        if is_blocked:
            logger.critical(f"IP BLOCKED due to brute-force: {ip_address}")
            threshold = int(crud.get_setting(db, "threshold", crud.THRESHOLD_DEFAULT))
            background_tasks.add_task(bot.send_telegram_alert, ip_address, threshold)
        raise HTTPException(status_code=401, detail="Incorrect username or password")

    crud.create_login_log(db, ip_address, login_data.username, "success", user_agent)
    crud.reset_failed_attempts(db, ip_address)
    access_token = security.create_access_token(data={"sub": admin.username})
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/api/health")
def health_check():
    return {"status": "ok"}
