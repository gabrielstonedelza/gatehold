"""FastAPI application factory."""

import asyncio
import contextlib
from collections.abc import AsyncIterator

import structlog
from anyio import to_thread
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from gatehold import __version__
from gatehold.analyst.analyst import Analyst
from gatehold.analyst.reviewer import Reviewer
from gatehold.api import (
    accounts,
    agents,
    analyst,
    approvals,
    audit,
    caps,
    cases,
    code,
    detections,
    events,
    exporters,
    governance,
    grants,
    health,
    ingest,
    inventory,
    live,
    overview,
    pins,
    policies,
    privacy,
    switches,
    tokens,
)
from gatehold.api.auth import SetupToken
from gatehold.api.limits import ApiLimits
from gatehold.api.passkeys import Passkeys
from gatehold.codeguard.snapshots import Snapshots
from gatehold.config import Settings
from gatehold.engine.analyze import Analyzer
from gatehold.engine.catalog import Catalog
from gatehold.exporters.dispatcher import Dispatcher
from gatehold.governance import daily
from gatehold.policy.guard import Guard
from gatehold.proxy import http
from gatehold.proxy.recorder import Recorder
from gatehold.proxy.windows import Windows
from gatehold.store.store import Store

log = structlog.get_logger(__name__)

MAINTENANCE_SECONDS = 300
POLICY_SECONDS = 2
STORAGE_SECONDS = 15
REPORT_SECONDS = 30


async def _explain_invalid(_: Request, error: Exception) -> JSONResponse:
    """What is wrong, without repeating what was sent: it can be a password or a key."""
    assert isinstance(error, RequestValidationError)  # noqa: S101 (narrows the type)
    problems = [{name: one[name] for name in ("type", "loc", "msg")} for one in error.errors()]
    return JSONResponse({"detail": problems}, status_code=422)


async def _maintain(store: Store, settings: Settings) -> None:
    while True:
        try:
            await to_thread.run_sync(store.collect_spool, settings.spool_dir)
            await to_thread.run_sync(store.events.maintain, settings.retention_days)
            await to_thread.run_sync(store.forget, max(settings.retention_days, 8))
            await to_thread.run_sync(store.code.forget, settings.retention_days)
            await to_thread.run_sync(store.review_register)
        except Exception:
            log.exception("maintenance_failed")
        await asyncio.sleep(MAINTENANCE_SECONDS)


async def _watch_policies(store: Store) -> None:
    while True:
        await asyncio.sleep(POLICY_SECONDS)
        await to_thread.run_sync(store.policies.reload)
        await to_thread.run_sync(store.profiles.reload)


async def _watch_storage(store: Store) -> None:
    while True:
        await to_thread.run_sync(store.check_storage)
        await asyncio.sleep(STORAGE_SECONDS)


async def _file_reports(store: Store) -> None:
    while True:
        try:
            await to_thread.run_sync(daily.file_if_due, store)
        except Exception:
            log.exception("daily_report_failed")
        await asyncio.sleep(REPORT_SECONDS)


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
        app.state.snapshots = Snapshots()
        app.state.coverage = store.coverage
        app.state.admin_token = settings.load_admin_token()
        app.state.setup_token = SetupToken()
        if not store.accounts.exist():
            token = app.state.setup_token.new()
            log.warning(
                "setup_needed",
                advice="Open this link within 30 minutes to create the first administrator. "
                "The setup page says how to get a new one.",
                url=f"{settings.console_origin}/setup#token={token}",
            )
        app.state.analyzer = Analyzer(Catalog.load(settings.catalog))
        if unclear := app.state.analyzer.catalog.unclear_remotes:
            log.warning(
                "internal_remotes_unclear",
                entries=unclear,
                effect="pushes to them count as sends",
                advice="Give host, owner and name, such as github.com/acme.",
            )
        app.state.guard = Guard(store.policies.snapshot, settings.policy_on_failure)
        app.state.conversations = http.Conversations(app.state.analyzer)
        app.state.windows = Windows(
            settings.windows_dir,
            app.state.ingest_token.encode(),
            settings.known_agents,
            app.state.coverage.over_http,
        )
        app.state.analyst = Analyst(store, settings, detections.find_evidence)
        assert settings.export_dir is not None  # noqa: S101 (Settings fills it in)
        dispatcher = Dispatcher(
            store.exporters,
            store.outbox,
            settings.export_dir,
            settings.console_origin,
            local_only=settings.local_only,
        )
        app.state.dispatcher = dispatcher
        await dispatcher.reload()
        app.state.reviewer = Reviewer(store, app.state.analyst)
        maintenance = asyncio.gather(
            _maintain(store, settings),
            _watch_policies(store),
            _watch_storage(store),
            _file_reports(store),
            app.state.reviewer.run(),
        )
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
            await dispatcher.close()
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
    app.add_exception_handler(RequestValidationError, _explain_invalid)
    app.add_middleware(ApiLimits)
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts, www_redirect=False
    )
    for router in (
        health.router,
        ingest.router,
        accounts.auth,
        accounts.users,
        accounts.look,
        tokens.api_tokens,
        tokens.enrollment,
        audit.router,
        inventory.router,
        agents.router,
        switches.router,
        approvals.router,
        caps.router,
        grants.router,
        governance.router,
        pins.router,
        detections.router,
        cases.router,
        code.router,
        policies.router,
        events.router,
        events.calls,
        overview.router,
        privacy.router,
        live.router,
        exporters.router,
        exporters.once,
        analyst.router,
    ):
        app.include_router(router, prefix="/api")
    app.include_router(http.router)
    return app
