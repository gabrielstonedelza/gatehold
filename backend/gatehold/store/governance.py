"""Records of simulations (addendum 01, A12) and compliance reports (A13)."""

from typing import Any

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import ReportType
from gatehold.store import audit
from gatehold.store.models import Report, SimulationRun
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
    def __init__(self, database: Engine, write: Writer) -> None:
        self._database = database
        self._write = write

    def add(self, report_type: ReportType, period: str, file_path: str, *, actor: str) -> Report:
        with self._write() as db:
            report = Report(
                type=report_type, period=period, file_path=file_path, generated_by=actor
            )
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
