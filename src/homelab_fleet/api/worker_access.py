"""Interactive GitHub sign-in, kept out of the service state, event stream and MCP."""

import asyncio
import os
from asyncio import create_task
from dataclasses import dataclass
from pathlib import Path
from time import monotonic, time
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Header, Request, Response
from pydantic import BaseModel, Field

from homelab_fleet.api.access import secure_operator_id
from homelab_fleet.core.runtime import Runtime
from homelab_fleet.core.service import ActionError
from homelab_fleet.domain.topology import LinuxHostConfig, T3EnvironmentConfig
from homelab_fleet.drivers import worker_github
from homelab_fleet.services.topology import TopologyService

type Status = Literal["ready", "sign_in_required", "unavailable", "missing_cli", "not_configured", "pending", "failed"]

_CACHE_SECONDS = 30
_START_TIMEOUT = 25


class WorkerAccess(BaseModel):
    node_id: str
    label: str
    status: Status
    attempt_id: str | None


class WorkerAccessReport(BaseModel):
    can_login: bool
    workers: list[WorkerAccess]


class GitHubDevicePrompt(BaseModel):
    attempt_id: str
    user_code: str = Field(pattern=r"^[A-Z0-9]{4}-[A-Z0-9]{4}$")
    expires_at: float


@dataclass(frozen=True)
class _Login:
    actor: str
    attempt_id: str
    worker: asyncio.Task[bool]
    completion: asyncio.Task[None]


async def _stop(*logins: _Login) -> None:
    # A second cancellation can interrupt the driver's SSH shutdown before the
    # remote login is reaped. HTTP disconnects must only cancel the waiter.
    for login in logins:
        if not login.worker.cancelling():
            login.worker.cancel()
    await asyncio.shield(asyncio.gather(*(login.completion for login in logins)))


class WorkerAccessManager:
    """Per-app coordinator. Only the initiating request receives the one-time user code."""

    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime
        self.directory = Path(os.getenv("HOMELAB_FLEET_WORKER_SSH_DIR", ""))
        self.logins: dict[str, _Login] = {}
        self._checks = asyncio.Semaphore(4)
        self._locks: dict[str, asyncio.Lock] = {}
        self._cache: dict[str, tuple[float, Status]] = {}

    async def close(self) -> None:
        await _stop(*self.logins.values())

    async def workers(self) -> dict[str, str]:
        topology = self.runtime.services.get("topology")
        if not isinstance(topology, TopologyService):
            raise ActionError("topology service unavailable", status=503)
        graph = await topology.reload_from_db()
        hosts = {
            node.config.host_node_id
            for node in graph.nodes
            if node.lifecycle == "live" and isinstance(node.config, T3EnvironmentConfig)
        }
        return {
            node.id: node.label
            for node in graph.nodes
            if node.lifecycle == "live"
            and isinstance(node.config, LinuxHostConfig)
            and (
                node.profile_id == "ubuntu-t3-worker"
                or node.config.arcus_profile == "server-worker"
                or (node.id in hosts and node.control_plane_role == "workload")
            )
        }

    def _config(self, node_id: str) -> Path | None:
        # Only call for validated, committed node IDs. No address or command comes from a request or graph.
        path = self.directory / f"{node_id}.conf"
        return path if path.is_absolute() and path.is_file() else None

    def _remember(self, node_id: str, status: Status) -> None:
        self._cache[node_id] = (monotonic(), status)

    async def _status(self, node_id: str, label: str, actor: str | None, since: float) -> WorkerAccess:
        async with self._locks.setdefault(node_id, asyncio.Lock()):
            login = self.logins.get(node_id)
            config = self._config(node_id)
            if login:
                status: Status = "pending"
            elif config is None:
                self._cache.pop(node_id, None)
                status = "not_configured"
            elif (cached := self._cache.get(node_id)) and cached[0] >= since:
                status = cached[1]
            else:
                async with self._checks:
                    status = await worker_github.probe(config, node_id)
                self._remember(node_id, status)
            return WorkerAccess(
                node_id=node_id,
                label=label,
                status=status,
                attempt_id=login.attempt_id
                if login is not None and login.actor == actor and not login.worker.done()
                else None,
            )

    async def report(self, actor: str | None, refresh: bool) -> WorkerAccessReport:
        since = monotonic() - (0 if refresh else _CACHE_SECONDS)
        workers = await self.workers()
        rows = await asyncio.gather(*(self._status(key, label, actor, since) for key, label in sorted(workers.items())))
        return WorkerAccessReport(can_login=actor is not None, workers=rows)

    async def _audit(self, node_id: str, actor: str, outcome: str) -> None:
        await self.runtime.record_audit(
            actor=actor,
            channel="api",
            tier="full_operator",
            action="monitoring.github_login",
            summary=f"GitHub CLI sign-in on {node_id}",
            outcome=outcome,
        )

    async def _finish(
        self, config: Path, node_id: str, actor: str, worker: asyncio.Task[bool], prompt: asyncio.Future[str | None]
    ) -> None:
        outcome = "failed"
        try:
            if await worker:
                # The CLI can finish before its credentials are usable by a new shell.
                status = await worker_github.probe(config, node_id)
                self._remember(node_id, status)
                if status == "ready":
                    outcome = "ok"
            else:
                self._remember(node_id, "failed")
        except asyncio.CancelledError:
            outcome = "cancelled"
        finally:
            try:
                await self._audit(node_id, actor, outcome)
            finally:
                self.logins.pop(node_id, None)
                if not prompt.done():
                    prompt.set_result(None)

    async def start(self, node_id: str, actor: str) -> GitHubDevicePrompt:
        if node_id not in await self.workers():
            raise ActionError("unknown worker", status=404)
        async with self._locks.setdefault(node_id, asyncio.Lock()):
            if node_id in self.logins:
                raise ActionError("sign-in already pending", status=409)
            config = self._config(node_id)
            if config is None:
                raise ActionError("worker connection is not configured", status=409)
            async with self._checks:
                status = await worker_github.probe(config, node_id)
            if status != "sign_in_required":
                self._remember(node_id, status)
                raise ActionError("worker is not ready for sign-in", status=409)
            if node_id not in await self.workers() or config != self._config(node_id):
                raise ActionError("worker changed during sign-in", status=409)
            await self._audit(node_id, actor, "started")
            self._cache.pop(node_id, None)
            prompt: asyncio.Future[str | None] = asyncio.get_running_loop().create_future()
            expires = time() + worker_github.LOGIN_TIMEOUT_S
            attempt_id = uuid4().hex
            # The operator can cancel only the SSH process. A separate task always
            # records the outcome, even if the worker is cancelled before launch.
            worker = create_task(worker_github.login(config, node_id, prompt.set_result))
            completion = asyncio.create_task(self._finish(config, node_id, actor, worker, prompt))
            login = _Login(actor, attempt_id, worker, completion)
            self.logins[node_id] = login
        try:
            async with asyncio.timeout(_START_TIMEOUT):
                code = await asyncio.shield(prompt)
        except (TimeoutError, asyncio.CancelledError) as error:
            await _stop(login)
            if isinstance(error, asyncio.CancelledError):
                raise
            raise ActionError("GitHub sign-in timed out", status=504) from None
        if code is None:
            raise ActionError("GitHub sign-in could not start", status=502)
        return GitHubDevicePrompt(attempt_id=attempt_id, user_code=code, expires_at=expires)

    async def cancel(self, node_id: str, actor: str, attempt_id: str | None) -> None:
        login = self.logins.get(node_id)
        if not login or login.worker.done() or login.actor != actor or login.attempt_id != attempt_id:
            raise ActionError("no sign-in for this operator", status=404)
        await _stop(login)


def mount_worker_access(router: APIRouter, manager: WorkerAccessManager, trusted_proxies: frozenset[str]) -> None:
    path = "/api/services/monitoring/worker-access"

    def operator_id(request: Request) -> str | None:
        actor, tier = request.state.identity
        return secure_operator_id(request.scope, trusted_proxies, actor) if tier == "full_operator" else None

    def operator(request: Request, action: str | None) -> str:
        actor = operator_id(request)
        if actor is None or action != "github-login":
            raise ActionError("operator access over HTTPS or direct loopback required", status=403)
        return actor

    @router.get(path, operation_id="worker_access", tags=["monitoring"])
    async def report(request: Request, response: Response, refresh: bool = False) -> WorkerAccessReport:
        response.headers["Cache-Control"] = "no-store"
        return await manager.report(operator_id(request), refresh)

    @router.post(path + "/{node_id}/github", operation_id="start_github_login", tags=["monitoring"])
    async def start(
        request: Request, response: Response, node_id: str, x_fleet_action: str | None = Header(None)
    ) -> GitHubDevicePrompt:
        response.headers["Cache-Control"] = "no-store"
        return await manager.start(node_id, operator(request, x_fleet_action))

    @router.delete(path + "/{node_id}/github", operation_id="cancel_github_login", status_code=204, tags=["monitoring"])
    async def cancel(
        request: Request,
        node_id: str,
        x_fleet_action: str | None = Header(None),
        x_fleet_attempt: str | None = Header(None),
    ) -> None:
        await manager.cancel(node_id, operator(request, x_fleet_action), x_fleet_attempt)
