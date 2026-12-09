"""The health check bounds the database query: a hung query does not block the event loop."""

import asyncio
import time
from types import SimpleNamespace
from typing import Any

import pytest

from security_shield.infrastructure.observability import health

pytestmark = pytest.mark.asyncio


async def test_a_hung_database_query_makes_the_process_unhealthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class HungSession:
        def execute(self, *args: Any) -> Any:
            time.sleep(3)  # a blocking query that would succeed, as the synchronous session runs it
            return SimpleNamespace(fetchone=lambda: (1,))

        def close(self) -> None:
            return None

    monkeypatch.setattr(health, "SessionLocal", HungSession)

    assert await asyncio.wait_for(health.healthy(), timeout=5) is False
