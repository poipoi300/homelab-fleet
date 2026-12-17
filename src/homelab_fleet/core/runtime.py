"""Shared Runtime owning storage, event bus, RFC 6902 state fan-out, and registered services."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, ClassVar

import jsonpatch
from pydantic import BaseModel, JsonValue, ValidationError

from homelab_fleet.core.cancellation import cancel_and_await, run_shielded
from homelab_fleet.core.db import AuditEntry, Database
from homelab_fleet.core.events import Event, EventBus, EventEnvelope, Severity
from homelab_fleet.core.metrics_db import MetricsDatabase
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import TIER_ORDER, ActionError, BoundAction, CapabilityTier, Service
from homelab_fleet.domain.secrets import format_validation_error, redact_sensitive, scrub_secrets_in_text


class ConfigReloaded(Event):
    type: ClassVar[str] = "service.config_reloaded"
    service_id: str

    def title(self) -> str:
        return f"Reloaded config for {self.service_id}"

    def severity(self) -> Severity:
        return "info"


STATE_FLUSH_S = 0.05
STATE_QUEUE_LIMIT = 500


@dataclass(frozen=True)
class InvocationContext:
    actor: str
    channel: str
    tier: CapabilityTier


_INVOCATION_CTX: ContextVar[InvocationContext | None] = ContextVar("fleet_invocation_ctx", default=None)


def current_invocation() -> InvocationContext | None:
    """Return the active invocation context (actor, channel, tier) if inside `Runtime.invoke`."""
    return _INVOCATION_CTX.get()


class StatePatch(BaseModel):
    """RFC 6902 state diff for one service against `rev - 1`."""

    service: str
    rev: int
    ops: list[dict[str, JsonValue]]


class StateSnapshot(BaseModel):
    """Full service state at a revision."""

    service: str
    rev: int
    state: dict[str, JsonValue]


@dataclass
class _Published:
    rev: int
    document: dict[str, Any]


@dataclass
class StateHub:
    """Coalesces service state changes and fans out RFC 6902 JSON patches."""

    _published: dict[str, _Published] = field(default_factory=dict)
    _dirty: dict[str, Service[Any, Any]] = field(default_factory=dict)
    _subscribers: set[asyncio.Queue[StatePatch | None]] = field(default_factory=set)
    _flush_scheduled: bool = False

    def register(self, service: Service[Any, Any]) -> None:
        self._published[service.id] = _Published(rev=0, document=service.state.model_dump(mode="json"))

    def mark_dirty(self, service: Service[Any, Any]) -> None:
        self._dirty[service.id] = service
        if self._flush_scheduled:
            return
        with contextlib.suppress(RuntimeError):
            asyncio.get_running_loop().call_later(STATE_FLUSH_S, self.flush)
            self._flush_scheduled = True

    def flush(self) -> None:
        self._flush_scheduled = False
        dirty, self._dirty = self._dirty, {}
        for service_id, service in dirty.items():
            published = self._published[service_id]
            document = service.state.model_dump(mode="json")
            ops = jsonpatch.make_patch(published.document, document).patch
            if not ops:
                continue
            published.rev += 1
            published.document = document
            patch = StatePatch(service=service_id, rev=published.rev, ops=ops)
            for queue in tuple(self._subscribers):
                if queue.full():
                    while not queue.empty():
                        queue.get_nowait()
                    queue.put_nowait(None)
                    continue
                queue.put_nowait(patch)

    def snapshot(self, service_id: str) -> StateSnapshot:
        published = self._published[service_id]
        return StateSnapshot(service=service_id, rev=published.rev, state=published.document)

    def snapshots(self) -> list[StateSnapshot]:
        return [self.snapshot(service_id) for service_id in self._published]

    @asynccontextmanager
    async def subscribe(self) -> AsyncIterator[asyncio.Queue[StatePatch | None]]:
        queue: asyncio.Queue[StatePatch | None] = asyncio.Queue(maxsize=STATE_QUEUE_LIMIT)
        self._subscribers.add(queue)
        try:
            yield queue
        finally:
            self._subscribers.discard(queue)


class Runtime:
    """Central process runtime passed to every registered service."""

    def __init__(self, paths: DataPaths) -> None:
        self.paths = paths
        self._db: Database | None = None
        self._metrics_db: MetricsDatabase | None = None
        self.bus = EventBus()
        self.states = StateHub()
        self.log = logging.getLogger("homelab_fleet")
        self.services: dict[str, Service[Any, Any]] = {}
        self._actions: dict[tuple[str, str], BoundAction] = {}
        self._watch_task: asyncio.Task[None] | None = None
        self._last_data_version: int = 0
        self._sync_lock = asyncio.Lock()

    @property
    def db(self) -> Database:
        if self._db is None:
            raise RuntimeError("database is opened at startup; call runtime.open() or runtime.start() first")
        return self._db

    @property
    def metrics_db(self) -> MetricsDatabase:
        if self._metrics_db is None:
            raise RuntimeError("metrics database is opened at startup; call runtime.open() or runtime.start() first")
        return self._metrics_db

    async def open(self) -> None:
        self.paths.ensure()
        self._db = await Database.open(self.paths.database)
        try:
            self._metrics_db = await MetricsDatabase.open(self.paths.metrics_database)
        except BaseException:
            await self._db.close()
            self._db = None
            raise

    async def sync_external_changes(self) -> bool:
        """Reload DB-backed services and persisted configs whenever another process (CLI/MCP) commits to SQLite."""
        async with self._sync_lock:
            if self._db is None:
                return False
            version = await self._db.data_version()
            if version == self._last_data_version:
                return False
            for service in self.services.values():
                if await service.load_config(notify=True):
                    self.publish(service.id, ConfigReloaded(service_id=service.id))
                reloader = getattr(service, "reload_from_db", None)
                if callable(reloader):
                    await reloader()
            self.states.flush()
            self._last_data_version = version
            return True

    async def _watch_db_loop(self) -> None:
        task = asyncio.current_task()
        assert task is not None
        try:
            while self._db is not None:
                await asyncio.sleep(0.15)
                try:
                    await self.sync_external_changes()
                except Exception:
                    self.log.exception("background SQLite sync failed")
                # A reload can swallow `stop()`'s cancellation or turn it into an error: return so `stop()` finishes.
                if task.cancelling():
                    return
        except asyncio.CancelledError:
            return

    async def start(self) -> None:
        if self._db is None:
            await self.open()
        try:
            for service in self.services.values():
                await service.load_config()
            for service in self.services.values():
                await service.start()
            self.states.flush()
            self._last_data_version = await self.db.data_version()
            self._watch_task = asyncio.create_task(self._watch_db_loop())
        except BaseException:
            await self.stop()
            raise

    async def _close_services_and_databases(self) -> None:
        try:
            for service in reversed(list(self.services.values())):
                try:
                    await service.stop()
                except Exception:
                    self.log.exception("service %s failed to stop", service.id)
        finally:
            metrics_db = self._metrics_db
            self._metrics_db = None
            db = self._db
            self._db = None
            try:
                if metrics_db is not None:
                    await metrics_db.close()
            finally:
                if db is not None:
                    await db.close()

    async def stop(self) -> None:
        watch_task = self._watch_task
        self._watch_task = None
        caller_cancelled = False
        cleanup_error: Exception | None = None

        async def _run_cleanup() -> None:
            nonlocal cleanup_error
            try:
                await self._close_services_and_databases()
            except Exception as error:
                cleanup_error = error
                raise

        try:
            if watch_task is not None:
                try:
                    await cancel_and_await(watch_task)
                except asyncio.CancelledError:
                    caller_cancelled = True
                    raise
        finally:
            try:
                await run_shielded(_run_cleanup())
            except asyncio.CancelledError:
                if cleanup_error is not None:
                    self.log.exception("cleanup failed while propagating shutdown cancellation", exc_info=cleanup_error)
                raise
            except Exception:
                if caller_cancelled:
                    self.log.exception("cleanup failed while propagating shutdown cancellation")
                else:
                    raise

    def register(self, services: Iterable[Service[Any, Any]]) -> None:
        for service in services:
            if service.id in self.services:
                raise ValueError(f"duplicate service id {service.id!r}")
            self.services[service.id] = service
            self.states.register(service)
            for bound in service.bound_actions():
                self._actions[(service.id, bound.id)] = bound

    def state_changed(self, service: Service[Any, Any]) -> None:
        self.states.mark_dirty(service)

    def publish(self, service_id: str, event: Event) -> EventEnvelope:
        return self.bus.publish(service_id, event)

    def action(self, service_id: str, action_id: str) -> BoundAction:
        try:
            return self._actions[(service_id, action_id)]
        except KeyError:
            raise ActionError(f"unknown action {service_id}.{action_id}", status=404) from None

    def notify_config_updated(self, service_id: str) -> None:
        self.publish(service_id, ConfigReloaded(service_id=service_id))

    async def record_audit(
        self,
        *,
        actor: str,
        channel: str,
        tier: str,
        action: str,
        summary: str,
        outcome: str,
    ) -> AuditEntry | None:
        if self._db is None:
            return None
        clean_actor = scrub_secrets_in_text(str(redact_sensitive(actor)))
        clean_action = scrub_secrets_in_text(str(redact_sensitive(action)))
        clean_summary = scrub_secrets_in_text(str(redact_sensitive(summary)))
        return await self._db.record_audit(
            actor=clean_actor,
            channel=channel,
            tier=tier,
            action=clean_action,
            summary=clean_summary,
            outcome=outcome,
        )

    async def invoke(
        self,
        service_id: str,
        action_id: str,
        payload: dict[str, JsonValue],
        *,
        actor: str = "local",
        channel: str = "api",
        tier: CapabilityTier = "full_operator",
    ) -> BaseModel:
        bound = self.action(service_id, action_id)
        should_audit = channel == "mcp" or not bound.meta.query

        if bound.meta.interactive_only and channel == "mcp":
            await self.record_audit(
                actor=actor,
                channel=channel,
                tier=tier,
                action=f"{service_id}.{action_id}",
                summary=f"Denied interactive-only action {bound.meta.title} on MCP channel",
                outcome="denied:403",
            )
            raise ActionError(
                f"action {service_id}.{action_id} is interactive-only (UI/CLI) and cannot be invoked over MCP",
                status=403,
            )

        if TIER_ORDER[bound.meta.min_tier] > TIER_ORDER[tier]:
            await self.record_audit(
                actor=actor,
                channel=channel,
                tier=tier,
                action=f"{service_id}.{action_id}",
                summary=f"Denied: requires tier {bound.meta.min_tier}",
                outcome="denied:403",
            )
            raise ActionError(
                f"action {service_id}.{action_id} requires tier {bound.meta.min_tier!r}, caller has {tier!r}",
                status=403,
            )

        try:
            request = bound.input_model.model_validate(payload)
        except ValidationError as error:
            if should_audit:
                await self.record_audit(
                    actor=actor,
                    channel=channel,
                    tier=tier,
                    action=f"{service_id}.{action_id}",
                    summary=f"Validation error on {bound.meta.title}",
                    outcome="error:422",
                )
            # Exclude raw `input_value` so rejected plaintext credentials never echo back to callers.
            summary = format_validation_error(error)
            raise ActionError(f"invalid input for {service_id}.{action_id}: {summary}", status=422) from error

        await self.sync_external_changes()
        token = _INVOCATION_CTX.set(InvocationContext(actor=actor, channel=channel, tier=tier))
        try:
            result = await bound.call(request)
        except ActionError as error:
            if should_audit:
                await self.record_audit(
                    actor=actor,
                    channel=channel,
                    tier=tier,
                    action=f"{service_id}.{action_id}",
                    summary=bound.meta.title,
                    outcome=f"denied:{error.status}" if error.status == 403 else f"error:{error.status}",
                )
            raise
        except Exception as error:
            with contextlib.suppress(Exception):
                await self.record_audit(
                    actor=actor,
                    channel=channel,
                    tier=tier,
                    action=f"{service_id}.{action_id}",
                    summary=f"Unexpected {type(error).__name__} during {bound.meta.title}",
                    outcome="error:500",
                )
            raise
        finally:
            _INVOCATION_CTX.reset(token)

        if should_audit:
            await self.record_audit(
                actor=actor,
                channel=channel,
                tier=tier,
                action=f"{service_id}.{action_id}",
                summary=bound.meta.title,
                outcome="ok",
            )
        return result
