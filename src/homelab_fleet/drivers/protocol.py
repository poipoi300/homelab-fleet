"""Typed live-driver execution protocol, command runner, rollback snapshots, and registry."""

from __future__ import annotations

import asyncio
import os
import secrets
import struct
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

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


class DriverRecoveryError(DriverError):
    """Raised when an apply step failed and the driver could not restore the node's previous state either."""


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


DnsProbeFn = Callable[[str, int, str, float], Awaitable[tuple[int, float]]]


def _encode_dns_query(txid: int, qname: str) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in qname.strip(".").split(".") if part)
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


async def udp_dns_probe(host: str, port: int, qname: str, timeout_s: float) -> tuple[int, float]:
    """Send a minimal RFC 1035 UDP DNS A query and return `(rcode, latency_ms)`."""
    txid = secrets.randbits(16)
    packet = _encode_dns_query(txid, qname)
    loop = asyncio.get_running_loop()
    reply_future: asyncio.Future[bytes] = loop.create_future()

    class _DnsProto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, _addr: object) -> None:
            if not reply_future.done():
                reply_future.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not reply_future.done():
                reply_future.set_exception(exc)

    started = time.perf_counter()
    transport, _ = await loop.create_datagram_endpoint(_DnsProto, remote_addr=(host, port))
    try:
        transport.sendto(packet)
        data = await asyncio.wait_for(reply_future, timeout=timeout_s)
    finally:
        transport.close()
    latency_ms = (time.perf_counter() - started) * 1000.0
    if len(data) < 12 or struct.unpack("!H", data[:2])[0] != txid:
        raise OSError("malformed or mismatched DNS response packet")
    rcode = data[3] & 0x0F
    return rcode, latency_ms


def _default_http_client(timeout_s: float, verify_tls: bool) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout_s, verify=verify_tls, follow_redirects=False)


def host_identity_matches(host_node: FleetNode | None, observed_hostname: str | None) -> bool:
    """Verify the running machine's observed hostname matches the target topology host node (fails closed)."""
    if host_node is None or not observed_hostname or not observed_hostname.strip():
        return False
    obs = observed_hostname.strip().rstrip(".").lower()
    obs_short = obs.split(".", 1)[0]
    expected_raw = getattr(host_node.config, "hostname", None)
    if isinstance(expected_raw, str) and expected_raw.strip():
        exp = expected_raw.strip().rstrip(".").lower()
        return obs == exp or obs_short == exp.split(".", 1)[0]
    return obs_short == host_node.id.lower()


def resolve_local_host_node_id(
    configured_local_host_id: str | None,
    driver_ctx: DriverContext,
) -> str | None:
    """Resolve the control plane's local host node ID with one precedence across probes and apply.

    Runtime inventory configuration wins over `DriverContext.local_host_node_id`, which serves as the
    fallback when no inventory configuration is attached.
    """
    if configured_local_host_id is not None and configured_local_host_id.strip():
        return configured_local_host_id.strip()
    if driver_ctx.local_host_node_id is not None and driver_ctx.local_host_node_id.strip():
        return driver_ctx.local_host_node_id.strip()
    return None


def resolve_observed_hostname(
    local_observation: NodeObservation | None,
    driver_ctx: DriverContext,
) -> str | None:
    """Resolve the running machine's observed hostname with one precedence across probes and apply.

    An explicit `DriverContext.observed_hostname` overrides `local_observation` (and fails closed if blank);
    otherwise the hostname metric from `local_observation` is used.
    """
    if driver_ctx.observed_hostname is not None:
        cleaned = driver_ctx.observed_hostname.strip()
        return cleaned or None
    if local_observation is not None:
        raw = local_observation.metrics.get("hostname")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def is_verified_local_host(host_node_id: str, graph: TopologyGraph, ctx: DriverContext) -> bool:
    """Return True only when `host_node_id` matches the resolved local host ID and the observed hostname."""
    if ctx.local_host_node_id is None or host_node_id != ctx.local_host_node_id:
        return False
    return host_identity_matches(graph.node_map().get(host_node_id), ctx.observed_hostname)


@dataclass
class DriverContext:
    """Runtime dependencies injected into live drivers (supports full mock/loopback testing)."""

    secrets: SecretResolver = field(default_factory=RuntimeSecretResolver)
    cmd: CommandRunner = field(default_factory=SubprocessCommandRunner)
    http_client_factory: Callable[[float, bool], httpx.AsyncClient] = _default_http_client
    dns_probe: DnsProbeFn | None = None
    timeout_s: float = 10.0
    verify_tls: bool = True
    enrolled_wg_pubkeys: Mapping[str, str] = field(default_factory=dict)
    local_host_node_id: str | None = None
    observed_hostname: str | None = None
    contract_scan_roots: Sequence[Path] = ()
    user_bus_available: bool | None = None

    def http_client(self, *, verify_tls: bool | None = None) -> httpx.AsyncClient:
        return self.http_client_factory(self.timeout_s, self.verify_tls if verify_tls is None else verify_tls)

    def effective_dns_probe(self) -> DnsProbeFn | None:
        """Return explicit DNS probe, or real UDP :53 probe only when using live default HTTP transport."""
        if self.dns_probe is not None:
            return self.dns_probe
        return udp_dns_probe if self.http_client_factory is _default_http_client else None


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
    ) -> StepOutcome:
        """Undo a step using `snapshot` and any driver-held rollback record.

        The planner also calls `rollback_step` for an in-flight step whose `apply_step` raised, returned
        `StepOutcome(status="failed")`, or was cancelled when the driver implements `InFlightRollbackDriver` and
        `holds_rollback(step)` returns `True`, passing the pre-apply snapshot (whose `payload` may be empty, e.g., on
        creates or non-live `before_node`s). Because `rollback_step` receives `before_graph` (not `after_graph`),
        drivers opting into in-flight rollback for creates, promotions, or target-path changes should capture any
        target coordinates needed for undo in their rollback record.
        """
        ...


@runtime_checkable
class InFlightRollbackDriver(Protocol):
    """Optional live-driver hook: report whether the current `apply_step` holds a rollback record.

    Contract:
    - `apply_step` MUST clear any prior record for `step.step_id` before its first `await` or validation failure,
      because `step_id` is deterministic and repeats across runs.
    - `apply_step` MUST store its rollback record before any live mutation `await` that may change the target, and
      drop it only when the target definitively refused the write unchanged, on rollback success, or on
      `release_rollback` (drivers that keep records until commit must also implement `RollbackReleasingDriver`,
      which the planner invokes for committed `status="ok"` steps).
    - `holds_rollback(step)` MUST be a fast, non-blocking, non-raising in-memory check returning `True` iff the
      driver holds a rollback record from the *current* `apply_step` invocation indicating the node may have changed
      and `rollback_step` can safely undo it (even when the pre-apply `ApplySnapshot.payload` is empty). Returning
      `False` asserts that the current `apply_step` either made no live change or already restored the target in-step
      (unless it raised `DriverRecoveryError`).
    - If a driver returns `holds_rollback(step) == True` after raising `DriverRecoveryError`, its `rollback_step`
      must not return `status="skipped"` unless the target is genuinely restored.
    """

    def holds_rollback(self, step: PlanStep) -> bool: ...


@runtime_checkable
class RollbackReleasingDriver(Protocol):
    """Optional live-driver hook: drop driver-held rollback records or on-disk copies once the run has committed."""

    async def release_rollback(self, step: PlanStep, ctx: DriverContext) -> None: ...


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
