"""FastAPI application factory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware

from gatehold import __version__
from gatehold.api import health
from gatehold.config import Settings
from gatehold.store.store import Store

log = structlog.get_logger(__name__)


def create_app(settings: Settings) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store = Store.open(settings)
        app.state.store = store
        log.info("started", version=__version__, data_dir=str(settings.data_dir))
        try:
            yield
        finally:
            store.close()

    app = FastAPI(
        title="Gatehold",
        version=__version__,
        lifespan=lifespan,
        openapi_url="/api/openapi.json",
        # The bundled docs pages load scripts from a public CDN.
        docs_url=None,
        redoc_url=None,
    )
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts, www_redirect=False
    )
    app.include_router(health.router, prefix="/api")
    return app
