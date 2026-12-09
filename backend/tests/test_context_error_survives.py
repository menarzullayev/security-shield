"""The ASGI log context must survive an error: the framework logs it after the middleware returned.

Decision 0008.76, the same rule as docs/standards/logging.
"""

from typing import Any, cast

import pytest
import structlog

from security_shield.infrastructure.observability.context_asgi import RequestLogContext

pytestmark = pytest.mark.asyncio


async def test_asgi_error_keeps_the_request_context() -> None:
    structlog.contextvars.clear_contextvars()

    async def app(scope: Any, receive: Any, send: Any) -> None:
        raise ValueError("boom")

    scope = {"type": "http", "method": "GET", "path": "/x", "headers": [(b"x-request-id", b"r1")]}
    with pytest.raises(ValueError, match="boom"):
        await RequestLogContext(app)(scope, cast(Any, None), cast(Any, None))
    assert structlog.contextvars.get_contextvars()["request_id"] == "r1"
    structlog.contextvars.clear_contextvars()
