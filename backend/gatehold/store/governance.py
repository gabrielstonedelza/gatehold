"""Records of simulations (addendum 01, A12) and compliance reports (A13)."""

import os
from datetime import date, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import ReportType
from gatehold.store import audit
from gatehold.store.models import Report, SimulationRun, User, now
from gatehold.store.options import DAILY_REPORT_UNTIL, Options
from gatehold.store.writer import Writer


class Simulations:
    def __init__(self, database: Engine, write: Writer) -> None:
        self._database = database
        self._write = write

    def add(
        self, scenario_ids: list[str], agent: str | None, results: dict[str, Any], *, actor: str
    ) -> SimulationRun:
        with self._write() as db:
            run = SimulationRun(
                scenario_ids=scenario_ids, agent=agent, results=results, triggered_by=actor
            )
            db.add(run)
            audit.record(
                db,
                actor,
                "simulation.run",
                f"simulation:{run.id}",
                scenarios=len(scenario_ids),
                agent=agent,
                coverage=results.get("coverage"),
            )
            db.flush()
            db.expunge(run)
        return run

    def everyone(self, limit: int = 100) -> list[SimulationRun]:
        """Newest first."""
        with DbSession(self._database) as db:
            return list(
                db.exec(select(SimulationRun).order_by(col(SimulationRun.ts).desc()).limit(limit))
            )

    def get(self, run_id: str) -> SimulationRun | None:
        with DbSession(self._database) as db:
            return db.get(SimulationRun, run_id)

    def latest(self) -> SimulationRun | None:
        """What ATLAS coverage is measured by."""
        found = self.everyone(limit=1)
        return found[0] if found else None


class Reports:
    def __init__(self, database: Engine, write: Writer, options: Options, directory: Path) -> None:
        """``directory`` is the data directory."""
        self._database = database
        self._write = write
        self._options = options
        self._directory = directory

    def file(
        self,
        report_type: ReportType,
        days: tuple[date, date],
        text: str,
        *,
        actor: str,
        daily_until: datetime | None = None,
    ) -> Report:
        """Keep a report. ``daily_until`` is for the one made by itself: until when it goes, which
        is noted only if the report was kept."""
        folder = self._directory / "reports"
        folder.mkdir(mode=0o700, exist_ok=True)
        stamp = now().strftime("%Y%m%dT%H%M%S%f")
        path = folder / f"{report_type.value}-{days[0]}-{days[1]}-{stamp}.md"
        try:
            # Only for the people who may see it in the console.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            with os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8") as f:
                f.write(text)
            return self._add(
                report_type, f"{days[0]}..{days[1]}", f"reports/{path.name}", actor, daily_until
            )
        except BaseException:
            path.unlink(missing_ok=True)
            raise

    def _add(
        self,
        report_type: ReportType,
        period: str,
        file_path: str,
        actor: str,
        daily_until: datetime | None,
    ) -> Report:
        with self._write() as db:
            report = Report(
                type=report_type, period=period, file_path=file_path, generated_by=actor
            )
            if daily_until:
                self._options.put(db, DAILY_REPORT_UNTIL, daily_until.isoformat())
            db.add(report)
            audit.record(
                db, actor, "report.generate", f"report:{report.id}", type=report_type.value
            )
            db.flush()
            db.expunge(report)
        return report

    def everyone(self, limit: int = 200) -> list[Report]:
        """Newest first."""
        with DbSession(self._database) as db:
            return list(
                db.exec(select(Report).order_by(col(Report.generated_at).desc()).limit(limit))
            )

    def get(self, report_id: str) -> Report | None:
        with DbSession(self._database) as db:
            return db.get(Report, report_id)

    def read_until(self, user_id: str) -> datetime:
        """Daily reports filed after this are new to them. Those from before they came are not."""
        with DbSession(self._database) as db:
            user = db.exec(select(User).where(User.id == user_id)).one()
            return user.reports_read_until or user.created_at

    def mark_read(self, report: Report, user_id: str) -> None:
        """Older ones count as read too: whoever opens the newest is up to date."""
        with self._write() as db:
            user = db.exec(select(User).where(User.id == user_id)).one()
            user.reports_read_until = max(
                report.generated_at, user.reports_read_until or user.created_at
            )
            db.add(user)
