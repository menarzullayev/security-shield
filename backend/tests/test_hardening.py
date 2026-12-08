"""Proxy trust, CORS, password rules and change, the reset script, and the deployment files."""

import getpass
import io
import logging
import os
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import reset_password
from app import crud, models, network, passwords, security
from app.database import get_db
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

BACKEND = Path(__file__).resolve().parent.parent
ROOT = BACKEND.parent
CURRENT = "current passphrase 1"
NEW = "another passphrase 2"
BAD_NEW = [
    ("", "at least 12"),
    (" " * 20, "at least 12"),
    ("admin123", "at least 12"),
    ("elevenchars", "at least 12"),
    ("p" * 73, "at most 72 bytes"),
    ("é" * 37, "at most 72 bytes"),
    ("with a nul \x00 byte", "invalid characters"),
]


def proxies(monkeypatch: pytest.MonkeyPatch, value: Any) -> Any:
    monkeypatch.setenv("TRUSTED_PROXIES", value)
    return network.load_trusted_proxies()


@pytest.fixture
def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: None)  # no app.log in the tree
    from app import main

    engine = create_engine(
        f"sqlite:///{tmp_path / 't.db'}", connect_args={"check_same_thread": False}
    )
    models.Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)

    def _db() -> Iterator[Session]:
        with session() as db:
            yield db

    main.app.dependency_overrides[get_db] = _db
    # not monkeypatch: undoing it would delete the attribute from Starlette's State
    configured = main.app.state.trusted_proxies
    main.app.state.trusted_proxies = []
    with session() as db:
        crud.create_admin(db, "root", CURRENT)
    main.app.state.sessions = session
    yield main.app
    main.app.dependency_overrides.clear()
    main.app.state.trusted_proxies = configured
    engine.dispose()


def http(app: Any, peer: Any = "203.0.113.9") -> Any:
    return TestClient(app, client=(peer, 50000), raise_server_exceptions=False)


def logged_ips(app: Any) -> Any:
    with app.state.sessions() as db:
        return [row.ip_address for row in db.query(models.LoginLog).order_by(models.LoginLog.id)]


def fail_login(
    client: TestClient, forwarded: Any = None, password: Any = "wrong password!!"
) -> Any:
    headers = {"X-Forwarded-For": forwarded} if forwarded else {}
    return client.post(
        "/api/login", json={"username": "root", "password": password}, headers=headers
    )


# X-Forwarded-For


def test_header_is_ignored_when_no_proxy_is_configured(app: Any) -> None:
    fail_login(http(app), forwarded="198.51.100.1")
    assert logged_ips(app) == ["203.0.113.9"]


def test_header_is_ignored_from_an_untrusted_peer(
    app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    app.state.trusted_proxies = proxies(monkeypatch, "10.0.0.2")
    fail_login(http(app, "203.0.113.9"), forwarded="198.51.100.1")
    assert logged_ips(app) == ["203.0.113.9"]


def test_rotating_the_header_does_not_avoid_the_block(app: Any) -> None:
    client = http(app)
    codes = [fail_login(client, forwarded=f"198.51.100.{n}").status_code for n in range(6)]
    assert codes == [401] * 5 + [403]


def test_header_cannot_get_someone_else_blocked(app: Any) -> None:
    for _ in range(5):
        fail_login(http(app), forwarded="198.51.100.77")
    assert fail_login(http(app, "198.51.100.77")).status_code == 401


@pytest.mark.parametrize(
    "peer, header, expected",
    [
        ("10.0.0.2", ["198.51.100.1"], "198.51.100.1"),
        ("10.0.0.2", ["6.6.6.6, 198.51.100.1"], "198.51.100.1"),  # client-supplied left part
        ("10.0.0.2", ["6.6.6.6", "198.51.100.1"], "198.51.100.1"),  # repeated header lines
        ("10.0.0.2", ["6.6.6.6, 198.51.100.1, 10.0.0.3"], "198.51.100.1"),  # two proxies
        ("10.0.0.2", ["10.0.0.3"], "10.0.0.3"),
        ("10.0.0.2", [], "10.0.0.2"),
        ("10.0.0.2", ["not-an-address"], "10.0.0.2"),
        ("10.0.0.2", ["6.6.6.6, junk, 10.0.0.3"], "10.0.0.3"),
        ("::ffff:10.0.0.2", ["198.51.100.1"], "198.51.100.1"),
        ("192.0.2.1", ["198.51.100.1"], "192.0.2.1"),
        ("unknown", ["198.51.100.1"], "unknown"),
    ],
)
def test_client_ip(monkeypatch: pytest.MonkeyPatch, peer: Any, header: Any, expected: Any) -> None:
    assert network.client_ip(peer, header, proxies(monkeypatch, "10.0.0.0/24")) == expected


@pytest.mark.parametrize("value", ["*", "0.0.0.0/0", "::/0", "proxy.local", "10.0.0.1/24"])
def test_unsafe_or_invalid_proxy_setting_is_refused(
    monkeypatch: pytest.MonkeyPatch, value: Any
) -> None:
    with pytest.raises(RuntimeError, match="TRUSTED_PROXIES"):
        proxies(monkeypatch, value)


# CORS


@pytest.mark.parametrize(
    "value",
    [
        "*",
        "null",
        "https://*.example.com",
        "example.com",
        "ftp://x.example.com",
        "https://x.example.com/path",
        "https://user@x.example.com",
        "http://localhost,*",
    ],
)
def test_loose_cors_setting_is_refused(monkeypatch: pytest.MonkeyPatch, value: Any) -> None:
    monkeypatch.setenv("CORS_ALLOW_ORIGINS", value)
    with pytest.raises(RuntimeError, match="CORS_ALLOW_ORIGINS"):
        network.load_cors_origins()


def preflight(allowed: Any, origin: Any) -> Any:
    """Start the real app in a fresh interpreter, because CORS is configured at import."""
    env = {**os.environ, "DATABASE_URL": "sqlite://"}
    env.pop("CORS_ALLOW_ORIGINS", None)
    if allowed is not None:
        env["CORS_ALLOW_ORIGINS"] = allowed
    code = f"""
import dotenv, logging
dotenv.load_dotenv = lambda *a, **k: False
logging.basicConfig = lambda **k: None
from fastapi.testclient import TestClient
from app.main import app
c = TestClient(app)
pre = c.options("/api/login", headers={{"Origin": {origin!r}, "Access-Control-Request-Method": "POST"}})
get = c.get("/api/health", headers={{"Origin": {origin!r}}})
print(pre.status_code, pre.headers.get("access-control-allow-origin"),
      get.headers.get("access-control-allow-origin"), get.headers.get("access-control-allow-credentials"))
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.split()


@pytest.mark.parametrize("allowed", [None, "", "https://admin.example.com"])
def test_other_origins_get_no_cors_headers(allowed: Any) -> None:
    assert preflight(allowed, "https://evil.example") == ["400", "None", "None", "None"]


def test_listed_origin_is_allowed_without_credentials() -> None:
    origin = "https://admin.example.com"
    assert preflight(f"http://localhost, {origin}/", origin) == ["200", origin, origin, "None"]


# Password rules and change


def auth() -> Any:
    return {"Authorization": f"Bearer {security.create_access_token({'sub': 'root'})}"}


def change(client: TestClient, current: Any, new: Any) -> Any:
    return client.put(
        "/api/admin/password",
        headers=auth(),
        json={"current_password": current, "new_password": new},
    )


def stored_password_is(app: Any, username: Any, password: Any) -> Any:
    with app.state.sessions() as db:
        stored = crud.get_admin_by_username(db, username)
        assert stored is not None
        return passwords.verify_password(password, stored.hashed_password)


@pytest.mark.parametrize("password, problem", BAD_NEW)
def test_new_admin_needs_an_acceptable_password(app: Any, password: Any, problem: Any) -> None:
    response = http(app).post(
        "/api/admin/users", headers=auth(), json={"username": "two", "password": password}
    )
    assert response.status_code == 422
    assert problem in response.json()["detail"]
    with app.state.sessions() as db:
        assert crud.get_admin_by_username(db, "two") is None


@pytest.mark.parametrize("password, problem", BAD_NEW + [(CURRENT, "must differ")])
def test_change_needs_an_acceptable_new_password(app: Any, password: Any, problem: Any) -> None:
    response = change(http(app), CURRENT, password)
    assert response.status_code == 422
    assert problem in response.json()["detail"]
    assert stored_password_is(app, "root", CURRENT)


def test_password_change_works(app: Any) -> None:
    client = http(app)
    assert change(client, CURRENT, NEW).status_code == 200
    assert (
        client.post("/api/login", json={"username": "root", "password": CURRENT}).status_code == 401
    )
    assert client.post("/api/login", json={"username": "root", "password": NEW}).status_code == 200


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer junk"}])
def test_change_needs_a_valid_token(app: Any, headers: Any) -> None:
    response = http(app).put(
        "/api/admin/password",
        headers=headers,
        json={"current_password": CURRENT, "new_password": NEW},
    )
    assert response.status_code == 401
    assert stored_password_is(app, "root", CURRENT)


@pytest.mark.parametrize("current", ["wrong password!!", "", "p" * 200, "nul\x00"])
def test_change_needs_the_current_password(app: Any, current: Any) -> None:
    response = change(http(app), current, NEW)
    assert response.status_code == 400
    assert response.json() == {"detail": "Current password is incorrect"}
    assert stored_password_is(app, "root", CURRENT)


def test_guessing_the_current_password_is_blocked_and_alerts(
    app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app import bot

    alerts = []

    async def _alert(ip: str, limit: int) -> None:
        alerts.append((ip, limit))

    monkeypatch.setattr(bot, "send_telegram_alert", _alert)
    client = http(app)
    codes = [change(client, "wrong password!!", NEW).status_code for _ in range(5)]
    assert codes == [400] * 5
    assert change(client, CURRENT, NEW).status_code == 403
    assert alerts == [("203.0.113.9", 5)]
    assert stored_password_is(app, "root", CURRENT)


def test_login_with_a_nul_byte_is_a_counted_failure(app: Any) -> None:
    assert fail_login(http(app), password="nul\x00byte").status_code == 401
    assert logged_ips(app) == ["203.0.113.9"]


def test_unencodable_password_is_rejected_not_crashing() -> None:
    assert passwords.password_problem("\ud800" * 12) == "Password contains invalid characters"
    assert passwords.verify_password("\ud800", passwords.get_password_hash(CURRENT)) is False


# reset_password.py


@pytest.fixture
def database(tmp_path: Path) -> Any:
    path = tmp_path / "reset.db"
    db = sqlite3.connect(path)
    db.execute(
        "CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE, hashed_password TEXT, is_active INT)"
    )
    for name, password in [("admin", "admin123"), ("other", CURRENT)]:
        db.execute(
            "INSERT INTO admins (username, hashed_password, is_active) VALUES (?, ?, 1)",
            (name, passwords.get_password_hash(password)),
        )
    db.commit()
    db.close()
    return path


def rows(path: Any) -> Any:
    db = sqlite3.connect(path)
    try:
        return db.execute("SELECT * FROM admins ORDER BY id").fetchall()
    finally:
        db.close()


def test_check_lists_default_passwords_and_changes_nothing(
    database: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    before = database.read_bytes()
    reset_password.main(["--db", str(database), "--check"])
    assert capsys.readouterr().out.splitlines() == [
        "Admins using the published default password: 1",
        "  admin",
    ]
    assert database.read_bytes() == before


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def run_reset(
    monkeypatch: pytest.MonkeyPatch, database: Any, username: Any, typed: Any, terminal: Any = True
) -> None:
    answers = iter(typed)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: next(answers))
    monkeypatch.setattr(sys, "stdin", _Terminal() if terminal else io.StringIO())
    reset_password.main(["--db", str(database), username])


def test_reset_changes_only_that_admins_hash(
    monkeypatch: pytest.MonkeyPatch, database: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    before = rows(database)
    run_reset(monkeypatch, database, "admin", [NEW, NEW])
    after = rows(database)
    assert after[1] == before[1]
    assert (after[0][0], after[0][1], after[0][3]) == (before[0][0], before[0][1], before[0][3])
    assert passwords.verify_password(NEW, after[0][2])
    assert NEW not in capsys.readouterr().out


@pytest.mark.parametrize(
    "username, typed, terminal",
    [
        ("admin", ["short", "short"], True),
        ("admin", ["p" * 73, "p" * 73], True),
        ("admin", [NEW, NEW + "x"], True),
        ("admin", [NEW, NEW], False),
        ("ghost", [NEW, NEW], True),
    ],
)
def test_reset_refuses_and_leaves_the_database_alone(
    monkeypatch: pytest.MonkeyPatch, database: Any, username: Any, typed: Any, terminal: Any
) -> None:
    before = database.read_bytes()
    with pytest.raises(SystemExit) as err:
        run_reset(monkeypatch, database, username, typed, terminal)
    assert err.value.code
    assert database.read_bytes() == before


def test_reset_does_not_create_a_missing_database(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        reset_password.main(["--db", str(tmp_path / "typo.db"), "--check"])
    assert not (tmp_path / "typo.db").exists()


def test_reset_script_needs_no_secret_key(database: Any) -> None:
    env = {k: v for k, v in os.environ.items() if k != "SECRET_KEY"}
    result = subprocess.run(
        [sys.executable, "reset_password.py", "--db", str(database), "--check"],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr


# Deployment files


def test_compose_mounts_only_a_data_directory() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "./backend_data:/data" in compose
    assert ":/app" not in compose
    assert "DATABASE_URL: sqlite:////data/sql_app.db" in compose
    assert "CORS_ALLOW_ORIGINS: ${CORS_ALLOW_ORIGINS:-}" in compose
    assert "TRUSTED_PROXIES: ${TRUSTED_PROXIES:-}" in compose


def test_dockerignore_excludes_secrets_data_and_environments() -> None:
    ignored = (BACKEND / ".dockerignore").read_text(encoding="utf-8").splitlines()
    for pattern in ["**/.env", "**/*.env", "**/*.db", "**/*.log", "**/venv", "**/.venv"]:
        assert pattern in ignored
    assert not any(line.startswith("!") for line in ignored)


def test_server_does_not_rewrite_the_client_address_itself() -> None:
    assert "--no-proxy-headers" in (BACKEND / "Dockerfile").read_text(encoding="utf-8")
