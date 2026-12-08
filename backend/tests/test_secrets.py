"""The app must not run with a guessable signing key or a default or oversized password."""

import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import create_admin
import pytest
from app import admin, security
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

BACKEND = Path(__file__).resolve().parent.parent
OLD_DEFAULT = "super-secret-key-change-me_please_do_not_use_in_prod"


def _start_app(key: Any) -> Any:
    """Import the app in a fresh interpreter, ignoring any .env file on this machine."""
    env = {k: v for k, v in os.environ.items() if k != "SECRET_KEY"}
    if key is not None:
        env["SECRET_KEY"] = key
    env["DATABASE_URL"] = "sqlite://"
    code = (
        "import dotenv; dotenv.load_dotenv = lambda *a, **k: False\n"
        "import logging; logging.basicConfig = lambda **k: None\n"
        "import app.main"
    )
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize(
    "key, problem",
    [
        (None, "missing or empty"),
        ("", "missing or empty"),
        (" " * 40, "missing or empty"),
        (OLD_DEFAULT, "old default"),
        (f"  {OLD_DEFAULT}  ", "old default"),
        ("k" * 31, "shorter than 32 bytes"),
        ("k" * 8 + " " * 40, "shorter than 32 bytes"),
    ],
)
def test_app_refuses_to_start_with_a_bad_key(key: Any, problem: Any) -> None:
    result = _start_app(key)
    assert result.returncode != 0
    assert "RuntimeError: SECRET_KEY " in result.stderr
    assert problem in result.stderr


@pytest.mark.parametrize("key", ["k" * 32, "é" * 16])  # the limit is in bytes
def test_app_starts_with_a_long_enough_key(key: Any) -> None:
    result = _start_app(key)
    assert result.returncode == 0, result.stderr


def test_error_does_not_echo_the_key() -> None:
    result = _start_app("short-but-private-value")
    assert result.returncode != 0
    assert "short-but-private-value" not in result.stderr


def test_compose_requires_the_key_from_the_environment() -> None:
    compose = (BACKEND.parent / "docker-compose.yml").read_text(encoding="utf-8")
    assert "SECRET_KEY: ${SECRET_KEY:?" in compose


def test_example_env_file_holds_no_value() -> None:
    lines = (BACKEND.parent / ".env.example").read_text(encoding="utf-8").splitlines()
    assert [line for line in lines if line.startswith("SECRET_KEY")] == ["SECRET_KEY="]


def test_image_build_does_not_create_an_admin() -> None:
    assert "create_admin" not in (BACKEND / "Dockerfile").read_text(encoding="utf-8")


@pytest.mark.parametrize("password", ["p" * 73, "é" * 37])
def test_login_with_oversized_password_is_just_wrong(password: Any) -> None:
    hashed = security.get_password_hash("p" * 72)
    assert security.verify_password(password, hashed) is False


def test_72_byte_password_still_works() -> None:
    hashed = security.get_password_hash("é" * 36)
    assert security.verify_password("é" * 36, hashed)


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    import logging

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: None)  # no app.log in the tree
    from app import main, models
    from app.database import get_db

    engine = create_engine(
        f"sqlite:///{tmp_path / 't.db'}", connect_args={"check_same_thread": False}
    )
    models.Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)

    def _db() -> Iterator[Session]:
        with session() as db:
            yield db

    main.app.dependency_overrides[get_db] = _db
    with session() as db:
        admin.crud.create_admin(db, "root", "correct horse battery")
    yield TestClient(main.app, raise_server_exceptions=False), session
    main.app.dependency_overrides.clear()
    engine.dispose()


@pytest.mark.parametrize("username", ["root", "ghost"])
def test_api_login_with_oversized_password_returns_401_and_is_logged(
    client: TestClient, username: Any
) -> None:
    http, session = client
    response = http.post("/api/login", json={"username": username, "password": "p" * 100})
    assert response.status_code == 401
    from app import models

    with session() as db:  # counts toward the brute-force block
        assert db.query(models.LoginLog).filter_by(status="failed").count() == 1


def test_api_rejects_a_new_admin_with_oversized_password(client: TestClient) -> None:
    http, session = client
    auth = {"Authorization": f"Bearer {security.create_access_token({'sub': 'root'})}"}
    password = "p" * 73
    response = http.post(
        "/api/admin/users", headers=auth, json={"username": "second", "password": password}
    )
    assert response.status_code == 422
    assert response.json() == {"detail": "Password must be at most 72 bytes"}
    with session() as db:
        assert admin.crud.get_admin_by_username(db, "second") is None


def test_api_rejects_a_token_signed_with_the_old_default(client: TestClient) -> None:
    import jwt

    http, _ = client
    token = jwt.encode({"sub": "root"}, OLD_DEFAULT, algorithm="HS256")
    response = http.get("/api/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


@pytest.mark.parametrize("password", ["", " " * 20, "admin123", "elevenchars", "p" * 73])
def test_create_admin_rejects_weak_or_oversized_password(
    monkeypatch: pytest.MonkeyPatch, password: Any
) -> None:
    monkeypatch.setenv("ADMIN_PASSWORD", password)
    with pytest.raises(SystemExit) as err:
        create_admin.read_password()
    assert err.value.code


def test_create_admin_has_no_fallback_without_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(SystemExit) as err:
        create_admin.read_password()
    assert "ADMIN_PASSWORD" in str(err.value.code)


def test_create_admin_accepts_a_strong_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADMIN_PASSWORD", "a-long-test-passphrase")
    assert create_admin.read_password() == "a-long-test-passphrase"
