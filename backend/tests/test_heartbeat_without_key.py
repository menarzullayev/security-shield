"""The heartbeat loop runs without a ping key (0008.11c); the key only decides the pings."""

import asyncio

import pytest

from security_shield.infrastructure.observability import heartbeat

pytestmark = pytest.mark.asyncio


async def test_without_a_key_the_loop_checks_health_and_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(heartbeat, "INTERVAL", 0.001)
    checks: list[int] = []
    pings: list[int] = []

    async def healthy() -> bool:
        checks.append(1)
        return True

    async def ping(*args: object, **kwargs: object) -> None:
        pings.append(1)

    monkeypatch.setattr(heartbeat, "ping", ping)
    async with heartbeat.heartbeat(None, "security-shield-bot", healthy):
        await asyncio.sleep(0.05)

    assert len(checks) >= 2
    assert pings == []
