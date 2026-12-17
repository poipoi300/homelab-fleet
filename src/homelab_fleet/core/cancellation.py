"""Cancellation shielding helpers compatible with both asyncio and AnyIO cancel scopes."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any

import anyio


async def cancel_and_await(task: asyncio.Task[Any]) -> None:
    """Cancel `task` and wait for it to finish, propagating caller cancellation instead of swallowing it.

    `task`'s own `CancelledError` is tolerated on normal shutdown. Because `asyncio.wait` never raises the
    awaited task's exception or cancellation, any `CancelledError` raised while waiting is unambiguously
    caller cancellation: it is forwarded to `task` so teardown stays bounded, subsequent waits are shielded
    from AnyIO per-tick redelivery, and the caller's `CancelledError` is re-raised once `task` finishes
    (retrieving any non-cancellation `task.exception()` first so asyncio never logs an unretrieved exception).
    """
    task.cancel()
    caller_cancelled: asyncio.CancelledError | None = None
    try:
        await asyncio.wait({task})
    except asyncio.CancelledError as error:
        caller_cancelled = error
        if not task.done():
            task.cancel()
            with anyio.CancelScope(shield=True):
                while not task.done():
                    try:
                        await asyncio.wait({task})
                    except asyncio.CancelledError as later_error:
                        caller_cancelled = later_error
                        task.cancel()
    if not task.cancelled():
        task_error = task.exception()
        if task_error is not None and caller_cancelled is None:
            raise task_error
    if caller_cancelled is not None:
        raise caller_cancelled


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
