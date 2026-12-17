"""Cancellation shielding helpers compatible with both asyncio and AnyIO cancel scopes."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any

import anyio


async def run_shielded[T](coro: Coroutine[Any, Any, T]) -> T:
    """Run `coro` to completion even under `asyncio.Task.cancel()` or `anyio.CancelScope` cancellation.

    Cancellation arriving before or while `coro` runs never interrupts it and always takes precedence over
    `coro`'s return value or exception once `coro` finishes (retrieving any inner exception first so asyncio
    never logs an unretrieved task exception).
    """
    task = asyncio.create_task(coro)
    cancelled: asyncio.CancelledError | None = None
    with anyio.CancelScope(shield=True):
        while not task.done():
            try:
                await asyncio.wait({task})
            except asyncio.CancelledError as error:
                cancelled = error
    try:
        if cancelled is not None:
            raise cancelled
        await anyio.lowlevel.checkpoint_if_cancelled()
    except asyncio.CancelledError:
        if not task.cancelled():
            task.exception()
        raise
    return task.result()
