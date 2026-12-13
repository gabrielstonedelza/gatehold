import asyncio

import pytest

from gatehold.store import live


def test_slow_readers_lose_the_oldest_and_are_told(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live, "MAX_WAITING", 2)

    async def use() -> None:
        feed = live.Live()
        subscription = feed.subscribe()
        assert await subscription.next(0.01) == []
        await asyncio.to_thread(feed.publish, [("event", {"n": n}) for n in range(5)])
        assert await subscription.next(1) == [
            ("missed", {"count": 3}),
            ("event", {"n": 3}),
            ("event", {"n": 4}),
        ]
        feed.unsubscribe(subscription)
        assert not feed.watched

    asyncio.run(use())


def test_viewers_whose_server_is_gone_are_forgotten() -> None:
    feed = live.Live()

    async def leave() -> None:
        feed.subscribe()

    asyncio.run(leave())
    feed.publish([("event", {})])
    assert not feed.watched
