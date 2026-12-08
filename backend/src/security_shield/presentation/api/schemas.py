from pydantic import BaseModel

MAX_USERNAME_CHARS = 64


class LoginRequest(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    token_type: str


class AdminCreate(BaseModel):
    username: str
    password: str


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class SettingsUpdate(BaseModel):
    threshold: int | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None
