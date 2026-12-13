"""FastAPI application factory."""

import asyncio
import contextlib
from collections.abc import AsyncIterator

import structlog
from anyio import to_thread
from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware

from gatehold import __version__
from gatehold.api import (
    accounts,
    audit,
    cases,
    detections,
    events,
    health,
    ingest,
    inventory,
    live,
    overview,
    policies,
)
from gatehold.api.limits import ApiLimits
from gatehold.api.passkeys import Passkeys
from gatehold.config import Settings
from gatehold.engine.analyze import Analyzer
from gatehold.engine.catalog import Catalog
from gatehold.policy.guard import Guard
from gatehold.proxy import http
from gatehold.proxy.recorder import Recorder
from gatehold.store.store import Store

log = structlog.get_logger(__name__)

MAINTENANCE_SECONDS = 300
POLICY_SECONDS = 2


async def _maintain(store: Store, settings: Settings) -> None:
    while True:
        try:
            await to_thread.run_sync(store.collect_spool, settings.spool_dir)
            await to_thread.run_sync(store.events.maintain, settings.retention_days)
            await to_thread.run_sync(store.forget, max(settings.retention_days, 8))
        except Exception:
            log.exception("maintenance_failed")
        await asyncio.sleep(MAINTENANCE_SECONDS)


async def _watch_policies(store: Store) -> None:
    while True:
        await asyncio.sleep(POLICY_SECONDS)
        await to_thread.run_sync(store.policies.reload)


def create_app(settings: Settings) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store = Store.open(settings)
        recorder = Recorder(store.add)
        app.state.settings = settings
        app.state.store = store
        app.state.recorder = recorder
        app.state.passkeys = Passkeys(store.accounts, settings.console_origin)
        app.state.ingest_token = settings.load_ingest_token()
        app.state.admin_token = settings.load_admin_token()
        app.state.analyzer = Analyzer(Catalog.load(settings.catalog))
        app.state.guard = Guard(store.policies.snapshot, settings.policy_on_failure)
        app.state.conversations = http.Conversations(app.state.analyzer)
        maintenance = asyncio.gather(_maintain(store, settings), _watch_policies(store))
        log.info("started", version=__version__, data_dir=str(settings.data_dir))
        try:
            async with http.create_client() as client:
                app.state.http_client = client
                yield
        finally:
            maintenance.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await maintenance
            await to_thread.run_sync(recorder.close)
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
    app.add_middleware(ApiLimits)
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts, www_redirect=False
    )
    for router in (
        health.router,
        ingest.router,
        accounts.auth,
        accounts.users,
        audit.router,
        inventory.router,
        detections.router,
        cases.router,
        policies.router,
        events.router,
        events.calls,
        overview.router,
        live.router,
    ):
        app.include_router(router, prefix="/api")
    app.include_router(http.router)
    return app
