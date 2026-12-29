"""Files a report on what agents did, once a day, by itself.

Each report begins where the one before it ended, so nothing is left out: not what happens after
the time of day it is made, nor what happened while the server was off.
"""

from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import structlog
from sqlmodel import Session as DbSession
from sqlmodel import col, func, select

from gatehold.control import ReportType
from gatehold.governance import activity
from gatehold.store.models import Agent, Report, now
from gatehold.store.options import DailyReport
from gatehold.store.store import Store

log = structlog.get_logger(__name__)

ACTOR = "gatehold"
DAY = timedelta(days=1)
FURTHEST = timedelta(days=7)
"""How far back a report goes at most, after the server was off or reports were."""


def last_due(plan: DailyReport, at: datetime) -> datetime:
    """The latest moment, up to ``at``, for which there should be a report."""
    local = at.astimezone(plan.zone)
    due = datetime.combine(local.date(), plan.at, plan.zone)
    if due > local:
        due = datetime.combine(local.date() - DAY, plan.at, plan.zone)
    return due.astimezone(ZoneInfo("UTC"))


def next_due(plan: DailyReport, at: datetime) -> datetime:
    local = last_due(plan, at).astimezone(plan.zone)
    due = datetime.combine(local.date() + DAY, plan.at, plan.zone)
    return due.astimezone(ZoneInfo("UTC"))


def file_if_due(store: Store, at: datetime | None = None) -> Report | None:
    plan = store.options.daily_report
    if not plan.enabled:
        return None
    due = last_due(plan, at or now())
    before = store.options.daily_report_until
    if before and before >= due:
        return None
    since = max(before or due - DAY, due - FURTHEST)
    with DbSession(store.database) as db:
        known = db.exec(
            select(func.count()).select_from(Agent).where(col(Agent.first_seen) < due)
        ).one()
    if not known:
        # Nothing to tell yet: nobody connected an agent.
        store.options.set_daily_report_until(due)
        return None
    text = activity.report(store, since, due, plan.zone)
    days = (since.astimezone(plan.zone).date(), due.astimezone(plan.zone).date())
    report = store.reports.file(
        ReportType.ACTIVITY,
        days,
        text,
        actor=ACTOR,
        daily_until=due,
    )
    store.live.publish([("report", {"id": report.id})])
    log.info("daily_report_filed", report=report.id)
    return report
