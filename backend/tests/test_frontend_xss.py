"""Values from the API must be shown as text by the admin panel, never run.

The browser tests need `pip install playwright` and an installed Edge or Chrome (or
`playwright install chromium`); without them they are reported as skipped.
"""

import functools
import json
import logging
import re
import threading
from collections.abc import Iterator
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import pytest
from app import crud, models, schemas, security
from app.database import get_db
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

FRONTEND = Path(__file__).resolve().parent.parent.parent / "frontend"

MARKUP = '<img src=x onerror="window.pwned=1">'
IN_HANDLER = "');window.pwned=1;('"  # closes the string in an inline onclick
IN_PATH = "../users?x=#"

SINKS = {
    "HTML parsing": r"\b(innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|DOMParser|srcdoc)\b|document\.write",
    "code from a string": r"\beval\s*\(|\bnew\s+Function\b|set(Timeout|Interval)\s*\(\s*['\"`]",
    "inline event handler": r"""[\s"'`]on[a-z]+\s*=\s*["'`\\]""",
    "javascript: URL": r"javascript:",
}


@pytest.mark.parametrize(
    "path",
    sorted(p for p in FRONTEND.rglob("*") if p.suffix in (".js", ".html")),
    ids=lambda p: p.name,
)
@pytest.mark.parametrize("kind", SINKS)
def test_frontend_has_no_unsafe_sink(path: Any, kind: Any) -> None:
    found = [
        f"{n}: {line.strip()}"
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if re.search(SINKS[kind], line)
    ]
    assert not found, f"{kind} in {path.name}: {found}"


def test_request_paths_encode_the_address() -> None:
    script = (FRONTEND / "app.js").read_text(encoding="utf-8")
    assert "blacklist/${ip" not in script


# The panel in a real browser, with a hostile value in every field the API returns.

FAKE_API: Any = {
    "stats": {
        "today_total_logs": MARKUP,
        "today_failed_logs": MARKUP,
        "total_blocked_ips": MARKUP,
        "threshold": 5,
    },
    "logs": {
        "total": 1,
        "page": MARKUP,
        "pages": MARKUP,
        "data": [{"timestamp": MARKUP, "ip_address": MARKUP, "username": MARKUP, "status": MARKUP}],
    },
    "blacklist": [
        {"ip_address": IN_HANDLER, "reason": MARKUP, "created_at": MARKUP},
        {"ip_address": MARKUP, "reason": IN_HANDLER, "created_at": MARKUP},
        {"ip_address": IN_PATH, "reason": "path", "created_at": MARKUP},
    ],
    "users": [{"id": MARKUP, "username": MARKUP}],
}


class _Quiet(SimpleHTTPRequestHandler):
    def log_message(self, message: str, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def panel_url() -> Iterator[Any]:
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(_Quiet, directory=str(FRONTEND))
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/index.html"
    server.shutdown()


@pytest.fixture(scope="module")
def browser() -> Iterator[Any]:
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright is not installed")
    with sync_api.sync_playwright() as playwright:
        errors = []
        for channel in (None, "msedge", "chrome"):
            try:
                found = playwright.chromium.launch(headless=True, channel=channel)
                break
            except sync_api.Error as error:
                errors.append(str(error).splitlines()[0])
        else:
            pytest.skip(f"no browser to launch: {errors}")
        yield found
        found.close()


def test_panel_shows_hostile_values_as_text(browser: Any, panel_url: Any) -> Any:
    context = browser.new_context()
    page = context.new_page()
    requests = []

    def api(route: Any) -> None:
        request = route.request
        requests.append((request.method, request.url))
        name = urlsplit(request.url).path.removeprefix("/api/admin/")
        route.fulfill(
            status=200,
            body=json.dumps(FAKE_API.get(name, {"detail": "ok"})),
            content_type="application/json",
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Headers": "*",
                "Access-Control-Allow-Methods": "*",
            },
        )

    # nothing may leave the browser for a real server on port 8000
    context.route("http://127.0.0.1:8000/**", api)
    context.add_init_script("localStorage.setItem('token', 'test-token')")
    page.on("dialog", lambda dialog: dialog.accept())
    page.goto(panel_url)

    def settle() -> None:
        page.wait_for_timeout(500)
        assert page.evaluate("window.pwned") is None, "a value from the API ran as script"
        assert page.locator("tbody img").count() == 0, "a value from the API became markup"

    def cells(body: str) -> list[str]:
        return list(page.locator(f"#{body} td").all_text_contents())

    page.locator("#logsTableBody tr").first.wait_for()
    settle()
    assert cells("logsTableBody")[1:3] == [MARKUP, MARKUP]

    page.click("#tabBlacklist")
    page.locator("#blacklistTableBody tr").first.wait_for()
    settle()
    shown = cells("blacklistTableBody")
    assert [shown[0], shown[1], shown[4], shown[5]] == [IN_HANDLER, MARKUP, MARKUP, IN_HANDLER]

    for row in (0, 2):
        before = len(requests)
        page.locator("#blacklistTableBody button").nth(row).click()
        settle()
        deleted = [url for method, url in requests[before:] if method == "DELETE"]
        value = FAKE_API["blacklist"][row]["ip_address"]
        assert len(deleted) == 1
        # the whole value stays one path segment
        segment = deleted[0].removeprefix("http://127.0.0.1:8000/api/admin/blacklist/")
        assert "/" not in segment and "?" not in segment and "#" not in segment
        assert unquote(segment) == value

    page.click("#tabAdmins")
    page.locator("#adminsTableBody tr").first.wait_for()
    settle()
    assert cells("adminsTableBody") == [MARKUP, MARKUP]
    context.close()


# Username limits


@pytest.fixture
def api_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: None)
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
    with session() as db:
        crud.create_admin(db, "r" * schemas.MAX_USERNAME_CHARS, "current passphrase 1")
    yield TestClient(main.app, raise_server_exceptions=False), session
    main.app.dependency_overrides.clear()
    engine.dispose()


def logged(session: Any) -> Any:
    with session() as db:
        return [(row.username, row.status) for row in db.query(models.LoginLog)]


@pytest.mark.parametrize("username", ["a" * 65, "a" * 100_000, "r" * 65])
def test_long_username_is_a_counted_failure_and_stored_short(api_app: Any, username: Any) -> None:
    http, session = api_app
    response = http.post(
        "/api/login", json={"username": username, "password": "current passphrase 1"}
    )
    assert response.status_code == 401
    assert logged(session) == [(username[:64], "failed")]


def test_unencodable_username_is_a_counted_failure(api_app: Any) -> None:
    http, session = api_app
    response = http.post(
        "/api/login",
        content=b'{"username": "x\\ud800", "password": "y"}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 401
    assert logged(session) == [("x?", "failed")]


def test_username_at_the_limit_can_log_in(api_app: Any) -> None:
    http, _ = api_app
    response = http.post(
        "/api/login", json={"username": "r" * 64, "password": "current passphrase 1"}
    )
    assert response.status_code == 200


@pytest.mark.parametrize("username", ["", "   ", "a" * 65])
def test_new_admin_username_limits(api_app: Any, username: Any) -> None:
    http, session = api_app
    auth = {"Authorization": f"Bearer {security.create_access_token({'sub': 'r' * 64})}"}
    response = http.post(
        "/api/admin/users",
        headers=auth,
        json={"username": username, "password": "another passphrase 2"},
    )
    assert response.status_code == 422
    with session() as db:
        assert len(crud.get_all_admins(db)) == 1
