"""Fluent catalogues, heartbeat URLs, error scrubbing and the startup wiring."""

import asyncio
import re
from pathlib import Path
from typing import Any

import aiohttp
import pytest
import sentry_sdk

from security_shield.i18n import LOCALES, t
from security_shield.infrastructure.observability import errors, health, heartbeat, wiring

ROOT = Path(__file__).resolve().parents[1] / "src" / "security_shield" / "i18n" / "locales"
SLUG = "security-shield-api"
KEY = "test-ping-key"
REDACT_ME = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"


def _keys(lang: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    current: str | None = None
    for line in (ROOT / lang / "bot.ftl").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([a-z][a-z0-9-]*) =", line)
        if match:
            current = match.group(1)
            found[current] = set()
        if current is not None:
            found[current] |= set(re.findall(r"\$(\w+)", line))
    return found


def test_every_language_has_the_same_keys_and_variables() -> None:
    reference = _keys("uz")
    assert reference
    for lang in LOCALES:
        assert _keys(lang) == reference, lang


@pytest.mark.parametrize("lang", LOCALES)
def test_alert_renders_in_every_language(lang: str) -> None:
    text = t("alert-bruteforce", lang, ip="1.2.3.4", limit="5", time="T")
    assert "1.2.3.4" in text and "5" in text and "T" in text


def test_unknown_key_is_an_error() -> None:
    with pytest.raises(KeyError):
        t("no-such-key", "uz")


class FakeResponse:
    async def __aenter__(self) -> FakeResponse:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    def raise_for_status(self) -> None:
        return None


class FakeSession:
    def __init__(self) -> None:
        self.urls: list[str] = []

    def get(self, url: str) -> FakeResponse:
        self.urls.append(url)
        return FakeResponse()


@pytest.mark.parametrize("signal", ["", "/start", "/fail"])
def test_every_ping_carries_create_1(signal: str) -> None:
    session = FakeSession()
    asyncio.run(heartbeat.ping(session, KEY, SLUG, signal))  # type: ignore[arg-type]  # fake
    assert session.urls == [f"https://hc-ping.com/{KEY}/{SLUG}{signal}?create=1"]


def test_no_key_means_no_pings(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: object, **__: object) -> None:
        raise AssertionError("no HTTP session without HC_PING_KEY")

    monkeypatch.setattr(aiohttp, "ClientSession", forbidden)

    async def healthy() -> bool:
        return True

    async def body() -> str:
        async with heartbeat.heartbeat(None, SLUG, healthy):
            return "ran"

    assert asyncio.run(body()) == "ran"


def test_scrub_removes_extra_and_redacts_tokens() -> None:
    event: dict[str, Any] = {
        "logentry": {"message": f"bad token {REDACT_ME} for user 9"},
        "extra": {"uid": 9},
        "exception": {"values": [{"value": f"url https://api/bot{REDACT_ME}/getMe"}]},
    }
    cleaned = errors.scrub(event, {})  # type: ignore[arg-type]  # fake hint
    assert "extra" not in cleaned
    assert REDACT_ME not in str(cleaned)
    assert cleaned["logentry"] == {"message": "bad token [token] for user 9"}


def test_error_reporting_off_without_dsn(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: object, **__: object) -> None:
        raise AssertionError("sentry must not start without SENTRY_DSN")

    monkeypatch.delenv("SENTRY_DSN", raising=False)
    monkeypatch.setattr(sentry_sdk, "init", forbidden)
    wiring.start_error_reporting()


def test_health_checks_the_database() -> None:
    assert asyncio.run(health.healthy()) is True


def test_lifespan_runs_without_any_monitoring_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HC_PING_KEY", raising=False)
    monkeypatch.delenv("SENTRY_DSN", raising=False)

    async def body() -> str:
        async with wiring.lifespan(None):  # type: ignore[arg-type]  # the app is not used here
            return "up"

    assert asyncio.run(body()) == "up"
