"""Probes (/health, /ready on the database only, /metrics) and the alert metrics (0008.22)."""

import asyncio
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from prometheus_client import REGISTRY

from security_shield.infrastructure import telegram
from security_shield.infrastructure.observability import probes


async def _client(db_ok: bool) -> Any:
    async def check() -> bool:
        return db_ok

    client = TestClient(TestServer(probes.build_app(check)))
    await client.start_server()
    return client


async def _probe(db_ok: bool, path: str) -> tuple[int, Any]:
    client = await _client(db_ok)
    try:
        response = await client.get(path)
        body = await response.text()
        return response.status, body
    finally:
        await client.close()


def test_health_is_live_even_without_the_database() -> None:
    status, _ = asyncio.run(_probe(db_ok=False, path="/health"))
    assert status == 200


def test_ready_depends_on_the_database_only() -> None:
    status, body = asyncio.run(_probe(db_ok=True, path="/ready"))
    assert status == 200
    assert '"db": true' in body


def test_ready_is_503_when_the_database_fails() -> None:
    status, _ = asyncio.run(_probe(db_ok=False, path="/ready"))
    assert status == 503


def test_metrics_expose_the_alert_series() -> None:
    status, body = asyncio.run(_probe(db_ok=True, path="/metrics"))
    assert status == 200
    assert "security_shield_alert_failures_total" in body
    assert "security_shield_alert_last_success_timestamp" in body


def test_probe_port_defaults_and_reads_the_env() -> None:
    assert probes.port_from_env(None) == probes.DEFAULT_PORT
    assert probes.port_from_env("9050") == 9050


class _Response:
    async def __aenter__(self) -> _Response:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None


class _Session:
    def __init__(self, fail: bool) -> None:
        self.fail = fail

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    def post(self, *args: object, **kwargs: object) -> _Response:
        if self.fail:
            raise ConnectionError("telegram unreachable")
        return _Response()


class _DB:
    def close(self) -> None:
        return None


@pytest.fixture
def alert_config(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = {"telegram_bot_token": "TOKEN-FOR-TEST", "telegram_chat_id": "1"}
    monkeypatch.setattr(telegram, "SessionLocal", lambda: _DB())
    monkeypatch.setattr(telegram, "get_setting", lambda db, key, default="": settings[key])


def test_failed_alert_increments_the_failure_counter(
    alert_config: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aiohttp, "ClientSession", lambda: _Session(fail=True))
    before = REGISTRY.get_sample_value("security_shield_alert_failures_total") or 0

    asyncio.run(telegram.send_telegram_alert("203.0.113.7", 5))

    assert REGISTRY.get_sample_value("security_shield_alert_failures_total") == before + 1


def test_sent_alert_sets_the_last_success_time(
    alert_config: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aiohttp, "ClientSession", lambda: _Session(fail=False))

    asyncio.run(telegram.send_telegram_alert("203.0.113.7", 5))

    assert (REGISTRY.get_sample_value("security_shield_alert_last_success_timestamp") or 0) > 0
