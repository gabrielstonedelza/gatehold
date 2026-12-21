"""Sends what agents changed to the AI provider, if an administrator switched that on (addendum 02,
section 6). Nobody looks at each request before it is sent, unlike those of the AI analyst. That is
why this has a switch of its own, a limit per day, and an entry in the audit log for each."""

import asyncio
import secrets

import structlog
from anyio import to_thread

from gatehold.analyst.analyst import Analyst, OffError
from gatehold.analyst.providers import ProviderError
from gatehold.analyst.review import SCHEMA, SYSTEM, BadAnswerError, message, read
from gatehold.store.reviews import MOST_A_DAY, Batch
from gatehold.store.store import Store
from gatehold.store.vault import WrongKeyError

log = structlog.get_logger(__name__)

EVERY = 5.0
"""Seconds between looking for changes."""
ACTOR = "gatehold"


class Reviewer:
    def __init__(self, store: Store, analyst: Analyst) -> None:
        self._store = store
        self._analyst = analyst

    async def run(self) -> None:
        while True:
            await asyncio.sleep(EVERY)
            try:
                await self.look()
            except Exception:
                log.exception("review_failed")

    async def look(self) -> None:
        """Reviews what is waiting, one request after the other."""
        for batch in await to_thread.run_sync(self._store.reviews.waiting):
            await self.review(batch)

    async def review(self, batch: Batch) -> None:
        reviews = self._store.reviews
        try:
            settings = await to_thread.run_sync(self._analyst.settings)
        except OffError:
            return
        model = settings.model

        def failed(problem: str, characters: int = 0) -> None:
            reviews.failed(batch, problem, model=model, characters=characters)

        if await to_thread.run_sync(reviews.today) >= MOST_A_DAY:
            await to_thread.run_sync(
                failed, f"There were {MOST_A_DAY} reviews in 24 hours, which is the limit."
            )
            return
        text = message(secrets.token_hex(8), batch.task, batch.changes, batch.findings)
        try:
            answer = await self._analyst.ask_unseen(
                "review_code",
                f"code_session:{batch.session_id}",
                system=SYSTEM,
                message=text,
                schema=SCHEMA,
                actor=ACTOR,
            )
            verdict = read(answer.text, batch.changes)
        except (ProviderError, BadAnswerError, WrongKeyError) as error:
            log.warning("review_failed", error=type(error).__name__)
            await to_thread.run_sync(failed, str(error), len(text))
            return
        except OffError:
            return  # switched off just now

        def save() -> None:
            reviews.answered(batch, verdict, model=answer.model, characters=len(text))

        await to_thread.run_sync(save)
