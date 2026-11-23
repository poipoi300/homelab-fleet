"""Typed domain events and bounded in-process pub/sub event bus."""

from __future__ import annotations

import asyncio
import itertools
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, JsonValue

Severity = Literal["info", "success", "warning", "error"]
QUEUE_LIMIT = 1000


class Event(BaseModel):
    """Base class for typed service events."""

    model_config = ConfigDict(frozen=True)

    type: ClassVar[str]
    node_id: str | None = None

    def title(self) -> str:
        return self.type

    def severity(self) -> Severity:
        return "info"


class EventEnvelope(BaseModel):
    """Wire representation of a published event."""

    seq: int
    ts: float
    service: str
    type: str
    node_id: str | None
    title: str
    severity: Severity
    data: dict[str, JsonValue]


class EventBus:
    """In-process fan-out for typed EventEnvelopes."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[EventEnvelope]] = set()
        self._sequence = itertools.count(1)

    def publish(self, service: str, event: Event) -> EventEnvelope:
        envelope = EventEnvelope(
            seq=next(self._sequence),
            ts=time.time(),
            service=service,
            type=event.type,
            node_id=event.node_id,
            title=event.title(),
            severity=event.severity(),
            data=event.model_dump(mode="json"),
        )
        for queue in tuple(self._subscribers):
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(envelope)
        return envelope

    @asynccontextmanager
    async def subscribe(self) -> AsyncIterator[asyncio.Queue[EventEnvelope]]:
        queue: asyncio.Queue[EventEnvelope] = asyncio.Queue(maxsize=QUEUE_LIMIT)
        self._subscribers.add(queue)
        try:
            yield queue
        finally:
            self._subscribers.discard(queue)
