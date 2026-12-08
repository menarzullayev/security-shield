"""Startup wiring for the API process: structured logs, error reporting, the probe server
on 127.0.0.1, and the heartbeat for the process lifetime."""

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from security_shield.infrastructure.observability import probes
from security_shield.infrastructure.observability.errors import init_error_reporting
from security_shield.infrastructure.observability.health import healthy
from security_shield.infrastructure.observability.heartbeat import heartbeat
from security_shield.infrastructure.observability.logging_setup import configure_logging

SLUG = "security-shield-api"


def start_error_reporting() -> None:
    init_error_reporting(os.getenv("SENTRY_DSN") or None, os.getenv("ENVIRONMENT", "dev"))


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    configure_logging()
    start_error_reporting()
    runner = await probes.start(healthy, env_port=os.getenv("SECURITY_SHIELD_PROBE_PORT"))
    try:
        async with heartbeat(os.getenv("HC_PING_KEY") or None, SLUG, healthy):
            yield
    finally:
        await runner.cleanup()
