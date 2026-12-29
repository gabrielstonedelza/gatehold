"""What this server keeps, and where anything could go from here. Read from what is really set up,
so that nobody has to take a promise for it."""

from datetime import date
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel
from sqlmodel import func, select

from gatehold.analyst.analyst import Analyst
from gatehold.analyst.providers import ADDRESSES
from gatehold.api.auth import Viewer
from gatehold.api.inventory import Db
from gatehold.config import Settings
from gatehold.local import is_here
from gatehold.store.models import Agent, AuditLog, Case, Detection, User
from gatehold.store.store import Store
from gatehold.store.vault import WrongKeyError

router = APIRouter()


class Way(BaseModel):
    """One way out that somebody set up."""

    kind: Literal["exporter", "analyst", "reviewer", "server", "packages"]
    name: str
    host: str | None
    """Missing if it is a file, or if the address cannot be decrypted."""
    here: bool
    """Whether it ends on this computer."""
    state: Literal["on", "off", "locked"]


class Kept(BaseModel):
    message_bytes: int
    oldest_messages: date | None
    """In UTC."""
    database_bytes: int
    agents: int
    detections: int
    cases: int
    people: int
    audit_entries: int


class Privacy(BaseModel):
    local_only: bool
    retention_days: int
    data_dir: str
    kept: Kept
    ways: list[Way]


def _ways(request: Request) -> list[Way]:
    store: Store = request.app.state.store
    settings: Settings = request.app.state.settings
    analyst: Analyst = request.app.state.analyst
    ways = []
    for exporter in store.exporters.all():
        host, here = None, False
        try:
            host = store.exporters.config(exporter).computer
            here = host is None or is_here(host)
        except WrongKeyError:
            pass
        locked = settings.local_only and not here
        state: Literal["on", "off", "locked"] = "off"
        if exporter.enabled:
            state = "locked" if locked else "on"
        ways.append(Way(kind="exporter", name=exporter.name, host=host, here=here, state=state))
    if chosen := store.analyst.get():
        host = settings.analyst_url.host if settings.analyst_url else None
        host = host or ADDRESSES[chosen.provider].removeprefix("https://")
        state = "off"
        if chosen.enabled:
            state = "locked" if analyst.locked else "on"
        ways.append(
            Way(
                kind="analyst",
                name=chosen.provider.value,
                host=host,
                here=is_here(host),
                state=state,
            )
        )
        if store.options.reviews_since is not None:
            ways.append(ways[-1].model_copy(update={"kind": "reviewer"}))
    for name, url in sorted(settings.servers.items()):
        host = url.host or ""
        ways.append(Way(kind="server", name=name, host=host, here=is_here(host), state="on"))
    if store.code.repos():
        ways.append(
            Way(
                kind="packages",
                name="Package checks",
                host="registry.npmjs.org, api.npmjs.org, pypi.org and api.osv.dev",
                here=False,
                state="on" if store.options.package_checks else "off",
            )
        )
    return ways


@router.get("/privacy")
def get_privacy(_: Viewer, db: Db, request: Request) -> Privacy:
    store: Store = request.app.state.store
    settings: Settings = request.app.state.settings

    def count(table: type) -> int:
        return db.exec(select(func.count()).select_from(table)).one()

    size, oldest = store.events.usage()
    database = settings.sqlite_path
    files = (database, database.with_name(f"{database.name}-wal"))
    return Privacy(
        local_only=settings.local_only,
        retention_days=settings.retention_days,
        data_dir=str(settings.data_dir),
        kept=Kept(
            message_bytes=size,
            oldest_messages=oldest,
            database_bytes=sum(file.stat().st_size for file in files if file.exists()),
            agents=count(Agent),
            detections=count(Detection),
            cases=count(Case),
            people=count(User),
            audit_entries=count(AuditLog),
        ),
        ways=_ways(request),
    )
