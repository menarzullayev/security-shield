"""Characterization of crud, tokens, guard and the Telegram alert, on an in-memory database.

Only the `app` names are used, so the same file runs on the pre-L3 tree (origin/main).
"""

import asyncio
import re
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

import aiohttp
import jwt
import pytest
from app import bot, crud, models, security
from app.database import Base
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool


@pytest.fixture
def db() -> Any:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session: Session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()


def test_setting_round_trip_and_default(db: Session) -> None:
    assert crud.get_setting(db, "threshold", "5") == "5"
    crud.set_setting(db, "threshold", "7")
    assert crud.get_setting(db, "threshold", "5") == "7"


def test_admin_is_stored_with_a_hash(db: Session) -> None:
    admin = crud.create_admin(db, "root", "a long enough password")
    assert admin.username == "root"
    assert admin.hashed_password != "a long enough password"
    assert crud.get_admin_by_username(db, "root") is not None
    assert crud.get_admin_by_username(db, "nobody") is None


def test_login_log_and_failed_attempts_reset(db: Session) -> None:
    crud.create_login_log(db, "1.2.3.4", "root", "failed", "ua")
    crud.create_login_log(db, "1.2.3.4", "root", "success", "ua")
    crud.reset_failed_attempts(db, "1.2.3.4")
    remaining = db.query(models.LoginLog).all()
    assert [row.status for row in remaining] == ["success"]


def test_threshold_blacklists_after_failed_attempts(db: Session) -> None:
    crud.set_setting(db, "threshold", "3")
    for _ in range(2):
        crud.create_login_log(db, "9.9.9.9", "x", "failed", "ua")
    assert crud.check_and_blacklist_ip(db, "9.9.9.9") is False
    crud.create_login_log(db, "9.9.9.9", "x", "failed", "ua")
    assert crud.check_and_blacklist_ip(db, "9.9.9.9") is True
    assert crud.is_ip_blacklisted(db, "9.9.9.9") is True


def test_expired_blacklist_entry_is_removed(db: Session) -> None:
    past = datetime.now(UTC) - timedelta(days=1)
    db.add(models.Blacklist(ip_address="8.8.8.8", reason="old", expires_at=past))
    db.commit()
    assert crud.is_ip_blacklisted(db, "8.8.8.8") is False
    assert db.query(models.Blacklist).count() == 0


def test_token_round_trip_and_lifetime() -> None:
    token = security.create_access_token({"sub": "root"})
    payload = jwt.decode(token, security.SECRET_KEY, algorithms=[security.ALGORITHM])
    assert payload["sub"] == "root"
    lifetime = payload["exp"] - datetime.now(UTC).timestamp()
    assert 29 * 60 < lifetime <= 30 * 60


def test_secret_key_refuses_short_or_default_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECRET_KEY", "short")
    with pytest.raises(RuntimeError, match="shorter than 32 bytes"):
        security.load_secret_key()
    monkeypatch.setenv("SECRET_KEY", "super-secret-key-change-me_please_do_not_use_in_prod")
    with pytest.raises(RuntimeError, match="old default"):
        security.load_secret_key()


def test_blocked_address_is_refused(db: Session) -> None:
    from app import guard

    db.add(models.Blacklist(ip_address="7.7.7.7", reason="test"))
    db.commit()

    class FakeHeaders:
        def getlist(self, _name: str) -> list[str]:
            return []

    class FakeRequest:
        client = type("C", (), {"host": "7.7.7.7"})()
        headers = FakeHeaders()
        app = type("A", (), {"state": type("S", (), {"trusted_proxies": []})()})()

    with pytest.raises(HTTPException) as refused:
        guard.check_blacklist(FakeRequest(), db)  # type: ignore[arg-type]  # fake request
    assert refused.value.status_code == 403


class FakeResponse:
    async def __aenter__(self) -> FakeResponse:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    def raise_for_status(self) -> None:
        return None


class FakeSession:
    posted: ClassVar[list[dict[str, Any]]] = []

    async def __aenter__(self) -> FakeSession:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    def post(self, url: str, json: dict[str, Any], timeout: Any) -> FakeResponse:
        FakeSession.posted.append({"url": url, "json": json})
        return FakeResponse()


def test_alert_is_silent_without_token(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bot, "SessionLocal", lambda: db)
    monkeypatch.setattr(aiohttp, "ClientSession", FakeSession)
    FakeSession.posted.clear()
    asyncio.run(bot.send_telegram_alert("1.2.3.4", 5))
    assert FakeSession.posted == []


def test_alert_message_carries_address_and_limit(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    crud.set_setting(db, "telegram_bot_token", "123:TOKEN")
    crud.set_setting(db, "telegram_chat_id", "42")
    monkeypatch.setattr(bot, "SessionLocal", lambda: db)
    monkeypatch.setattr(aiohttp, "ClientSession", FakeSession)
    FakeSession.posted.clear()
    asyncio.run(bot.send_telegram_alert("1.2.3.4", 5))
    assert len(FakeSession.posted) == 1
    sent = FakeSession.posted[0]
    assert sent["url"].endswith("/sendMessage")
    assert sent["json"]["chat_id"] == "42"
    assert "1.2.3.4" in sent["json"]["text"]
    assert ">5 xato" in sent["json"]["text"]


def test_alert_text_is_the_original_text(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    crud.set_setting(db, "telegram_bot_token", "123:TOKEN")
    crud.set_setting(db, "telegram_chat_id", "42")
    monkeypatch.setattr(bot, "SessionLocal", lambda: db)
    monkeypatch.setattr(aiohttp, "ClientSession", FakeSession)
    FakeSession.posted.clear()
    asyncio.run(bot.send_telegram_alert("1.2.3.4", 5))
    text = FakeSession.posted[0]["json"]["text"]
    stamp = re.search(r"Vaqt:</b> (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\n", text)
    assert stamp is not None
    expected = (
        "🚨 <b>DIQQAT: Brute-Force Hujumi!</b> 🚨\n\n"
        "🌐 <b>Bloklangan IP:</b> <code>1.2.3.4</code>\n"
        "🛡 <b>Qoida (Threshold):</b> >5 xato urinishlar\n"
        f"⏱ <b>Vaqt:</b> {stamp.group(1)}\n"
        "🔒 <b>Holat:</b> IP manzil mudofa devori orqali bloklandi."
    )
    assert text == expected
