"""Typed live-driver execution protocol, command runner, rollback snapshots, and registry."""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from homelab_fleet.domain.planner import PlanStep
from homelab_fleet.domain.secrets import assert_no_inline_secrets, scrub_secrets_in_text
from homelab_fleet.domain.topology import FleetNode, NodeKind, TopologyGraph
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.secret_resolver import RuntimeSecretResolver, SecretResolver


class DriverError(RuntimeError):
    """Raised when a live driver observe, snapshot, apply, or rollback operation fails."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        safe = scrub_secrets_in_text(message)
        super().__init__(safe)
        self.message = safe
        self.retryable = retryable


class ApplySnapshot(BaseModel):
    """Pre-change remote state captured immediately before mutating a live target."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    driver_kind: NodeKind
    captured_at: float = Field(default_factory=time.time)
    payload: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_no_secrets(self) -> ApplySnapshot:
        assert_no_inline_secrets(self.model_dump(mode="python"), "apply_snapshot")
        return self


class StepOutcome(BaseModel):
    """Result of executing or rolling back one planned step through a live driver."""

    model_config = ConfigDict(extra="forbid")

    step_id: str
    node_id: str
    status: Literal["ok", "skipped", "failed", "rolled_back"]
    detail: str
    duration_ms: int = 0
    changes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _scrub_and_verify(self) -> StepOutcome:
        self.detail = scrub_secrets_in_text(self.detail)
        self.changes = [scrub_secrets_in_text(item) for item in self.changes]
        assert_no_inline_secrets(self.model_dump(mode="python"), "step_outcome")
        return self


class CommandRunner(Protocol):
    """Strict argv-only subprocess runner (never shell=True)."""

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin_bytes: bytes | None = None,
        timeout_s: float = 30.0,
    ) -> tuple[int, str, str]:
        """Run `argv` and return `(returncode, stdout, stderr)`."""
        ...


class SubprocessCommandRunner:
    """Default asyncio subprocess runner executing strict argv vectors without a shell."""

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin_bytes: bytes | None = None,
        timeout_s: float = 30.0,
    ) -> tuple[int, str, str]:
        if not argv:
            raise DriverError("command argv must not be empty")
        merged_env = {**os.environ, **env} if env else None
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=merged_env,
            )
        except OSError as error:
            raise DriverError(f"failed to start {argv[0]!r}: {type(error).__name__}") from error
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(stdin_bytes), timeout=timeout_s)
        except TimeoutError as error:
            proc.kill()
            await proc.wait()
            raise DriverError(f"command {argv[0]!r} timed out after {timeout_s:.1f}s", retryable=True) from error
        return (
            int(proc.returncode or 0),
            stdout.decode("utf-8", "replace"),
            stderr.decode("utf-8", "replace"),
        )


def _default_http_client(timeout_s: float, verify_tls: bool) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout_s, verify=verify_tls, follow_redirects=False)


@dataclass
class DriverContext:
    """Runtime dependencies injected into live drivers (supports full mock/loopback testing)."""

    secrets: SecretResolver = field(default_factory=RuntimeSecretResolver)
    cmd: CommandRunner = field(default_factory=SubprocessCommandRunner)
    http_client_factory: Callable[[float, bool], httpx.AsyncClient] = _default_http_client
    timeout_s: float = 10.0
    verify_tls: bool = True
    enrolled_wg_pubkeys: Mapping[str, str] = field(default_factory=dict)

    def http_client(self, *, verify_tls: bool | None = None) -> httpx.AsyncClient:
        return self.http_client_factory(self.timeout_s, self.verify_tls if verify_tls is None else verify_tls)


class LiveNodeDriver(Protocol):
    """Unified live observe/snapshot/apply/rollback interface for one or more modeled NodeKinds."""

    node_kinds: tuple[NodeKind, ...]
    supports_apply: bool

    async def observe(self, node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> NodeObservation: ...

    async def snapshot(self, node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> ApplySnapshot: ...

    async def apply_step(
        self,
        step: PlanStep,
        before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome: ...

    async def rollback_step(
        self,
        step: PlanStep,
        snapshot: ApplySnapshot,
        before_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome: ...


class LiveDriverRegistry:
    """Maps each modeled NodeKind to its concrete live driver implementation."""

    def __init__(self, drivers: Sequence[LiveNodeDriver] = ()) -> None:
        self._by_kind: dict[NodeKind, LiveNodeDriver] = {}
        for driver in drivers:
            self.register(driver)

    def register(self, driver: LiveNodeDriver) -> None:
        for kind in driver.node_kinds:
            self._by_kind[kind] = driver

    def get(self, kind: NodeKind) -> LiveNodeDriver | None:
        return self._by_kind.get(kind)

    def supported_apply_kinds(self) -> frozenset[NodeKind]:
        return frozenset(kind for kind, drv in self._by_kind.items() if drv.supports_apply)
