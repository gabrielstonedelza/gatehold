"""What is known about packages, and whether they may be looked up (addendum 02, section 4.2)."""

from collections.abc import Iterable
from datetime import timedelta

from sqlalchemy import Engine, delete
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.codeguard.packages import Checked, Package, Registries, is_private, judge
from gatehold.codeguard.rules import Found
from gatehold.proxy.redact import Redactor
from gatehold.store.models import PackageCheck, now
from gatehold.store.options import Options
from gatehold.store.writer import Writer

KEPT = timedelta(hours=24)


def _key(one: Package) -> str:
    return f"{one.ecosystem}:{one.name}:{one.version or ''}"


class Packages:
    def __init__(self, database: Engine, write: Writer, options: Options) -> None:
        self._database = database
        self._write = write
        self._options = options
        self.registries = Registries()

    def review(self, wanted: dict[Package, int | None], allowed: Iterable[str] = ()) -> list[Found]:
        """What there is to object to, with the lines given. Takes seconds if a registry is slow,
        so never while the database is locked."""
        allowed = list(allowed)
        named = [one for one in wanted if not is_private(one.name, allowed)]
        private = self._options.private_packages
        # A private package is nobody's business, and would not be found either.
        asked = [one for one in named if not is_private(one.name, private)]
        # An agent picks the name, and could put a secret into it.
        redact = Redactor().text
        strange = {one for one in asked if redact(one.name) != one.name}
        results = self._look_up([one for one in asked if one not in strange])
        results |= dict.fromkeys(strange, Checked())
        return [found for one in asked if (found := judge(one, results[one], wanted[one]))]

    def _look_up(self, wanted: list[Package]) -> dict[Package, Checked]:
        if not wanted:
            return {}
        oldest = now() - KEPT
        with DbSession(self._database) as db:
            rows = db.exec(
                select(PackageCheck)
                .where(col(PackageCheck.id).in_([_key(one) for one in wanted]))
                .where(PackageCheck.checked_at >= oldest)
            )
            kept = {row.id: Checked.from_json(row.result) for row in rows}
        results = {one: kept[_key(one)] for one in wanted if _key(one) in kept}
        missing = [one for one in wanted if one not in results]
        if missing and self._options.package_checks:
            fresh = self.registries.ask(missing)
            results |= fresh
            known = {one: result for one, result in fresh.items() if result.reached}
            if known:
                with self._write() as db:
                    db.exec(delete(PackageCheck).where(col(PackageCheck.checked_at) < oldest))
                    for one, result in known.items():
                        db.merge(PackageCheck(id=_key(one), result=result.to_json()))
        return {one: results.get(one, Checked()) for one in wanted}
