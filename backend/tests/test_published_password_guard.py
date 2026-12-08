"""The service refuses to start while an admin has the published default password."""

import asyncio
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from security_shield.infrastructure.database import Base
from security_shield.infrastructure.persistence import models
from security_shield.infrastructure.persistence.published import (
    PUBLISHED_PASSWORD,
    check_no_published_passwords,
    users_with_published_password,
)
from security_shield.modules.auth.domain import passwords
from security_shield.presentation.api import app as app_module


@pytest.fixture
def session_factory(monkeypatch: pytest.MonkeyPatch) -> Iterator[sessionmaker[Session]]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(app_module, "SessionLocal", factory)
    yield factory
    engine.dispose()


def _add_admin(factory: sessionmaker[Session], name: str, password: str) -> None:
    with factory() as db:
        db.add(models.Admin(username=name, hashed_password=passwords.get_password_hash(password)))
        db.commit()


def test_published_hash_is_recognised() -> None:
    rows = [
        ("root", passwords.get_password_hash(PUBLISHED_PASSWORD)),
        ("ok", passwords.get_password_hash("a long new password")),
    ]
    assert users_with_published_password(rows) == ["root"]


def test_check_names_the_admin_and_never_the_password(
    session_factory: sessionmaker[Session],
) -> None:
    _add_admin(session_factory, "root", PUBLISHED_PASSWORD)
    with session_factory() as db, pytest.raises(RuntimeError) as refused:
        check_no_published_passwords(db)
    message = str(refused.value)
    assert (
        message == "admin root uses the published default password; run backend/reset_password.py"
    )
    assert PUBLISHED_PASSWORD not in message


def test_startup_is_blocked_by_a_published_admin(session_factory: sessionmaker[Session]) -> None:
    _add_admin(session_factory, "root", PUBLISHED_PASSWORD)

    async def start() -> None:
        async with app_module.startup(FastAPI()):
            pass

    with pytest.raises(RuntimeError, match="admin root uses the published default password"):
        asyncio.run(start())


def test_startup_passes_without_a_published_admin(session_factory: sessionmaker[Session]) -> None:
    _add_admin(session_factory, "root", "a long new password")

    async def start() -> str:
        async with app_module.startup(FastAPI()):
            return "up"

    assert asyncio.run(start()) == "up"
