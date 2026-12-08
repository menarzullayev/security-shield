"""Probes on 127.0.0.1 (0008.22): /health (liveness), /ready (the database answers),
/metrics. Telegram is used only to send alerts, so its state is a metric, not a readiness gate.
"""

from collections.abc import Awaitable, Callable

from aiohttp import web

from security_shield.infrastructure.observability import metrics

DEFAULT_PORT = 8084
HOST = "127.0.0.1"


def port_from_env(raw: str | None) -> int:
    value = (raw or "").strip()
    return int(value) if value else DEFAULT_PORT


def build_app(db_ok: Callable[[], Awaitable[bool]]) -> web.Application:
    async def health(_: web.Request) -> web.Response:
        return web.json_response({"status": "ok"})

    async def ready(_: web.Request) -> web.Response:
        ok = bool(await db_ok())
        return web.json_response(
            {"status": "ready" if ok else "not_ready", "db": ok}, status=200 if ok else 503
        )

    async def prom(_: web.Request) -> web.Response:
        payload, content_type = metrics.render()
        return web.Response(body=payload, content_type=content_type.split(";")[0])

    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/ready", ready)
    app.router.add_get("/metrics", prom)
    return app


async def start(
    db_ok: Callable[[], Awaitable[bool]], port: int | None = None, env_port: str | None = None
) -> web.AppRunner:
    runner = web.AppRunner(build_app(db_ok))
    await runner.setup()
    site = web.TCPSite(runner, HOST, port if port is not None else port_from_env(env_port))
    await site.start()
    return runner
