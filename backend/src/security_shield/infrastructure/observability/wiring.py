"""Startup wiring for the API process: error reporting, then the heartbeat for the process lifetime."""

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from security_shield.infrastructure.observability.errors import init_error_reporting
from security_shield.infrastructure.observability.health import healthy
from security_shield.infrastructure.observability.heartbeat import heartbeat

SLUG = "security-shield-api"


def start_error_reporting() -> None:
    init_error_reporting(os.getenv("SENTRY_DSN") or None, os.getenv("ENVIRONMENT", "dev"))


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    start_error_reporting()
    async with heartbeat(os.getenv("HC_PING_KEY") or None, SLUG, healthy):
        yield
