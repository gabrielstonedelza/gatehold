"""Health endpoint. Unauthenticated, so it reports states only and never error details."""

from collections.abc import Callable
from typing import Literal

import structlog
from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import text

from gatehold import __version__
from gatehold.store.coverage import policies_everywhere
from gatehold.store.store import Store

router = APIRouter()
log = structlog.get_logger(__name__)

State = Literal["ok", "error"]


class Health(BaseModel):
    status: State
    version: str
    components: dict[str, State | Literal["low"]]
    """Only the storage can be ``low``: it still works, but not for long."""
    policies_everywhere: bool | None = None
    """As in the overview."""


def _probe(name: str, check: Callable[[], object]) -> State:
    try:
        check()
    except Exception:
        log.exception("health_check_failed", component=name)
        return "error"
    return "ok"


@router.get("/health", responses={503: {"model": Health}}, response_model_exclude_none=True)
def health(request: Request, response: Response) -> Health:
    store: Store = request.app.state.store

    def database() -> None:
        with store.database.connect() as connection:
            connection.execute(text("SELECT 1 FROM alembic_version"))

    components: dict[str, State | Literal["low"]] = {
        "database": _probe("database", database),
        "events": _probe("events", store.events.check),
        # Whether what happens is saved. Restarting does not help, so this is no 503 either.
        "storage": store.storage.state,
        # The previous policies stay in force, but not what their author thinks.
        "policies": "error" if store.policies.problem else "ok",
        "profiles": "error" if store.profiles.problem else "ok",
    }
    healthy = all(state != "error" for state in components.values())
    if "error" in (components["database"], components["events"]):
        # Not for policies or profiles: restarting would lose the previous ones, which protect.
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    everywhere: bool | None = None
    if components["database"] == "ok":
        everywhere = policies_everywhere(store)
    return Health(
        status="ok" if healthy else "error",
        version=__version__,
        components=components,
        policies_everywhere=everywhere,
    )
