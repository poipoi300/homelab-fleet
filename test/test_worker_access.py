"""Use a temporary committed topology and simulated workers. No real logins or hosts."""

import asyncio
import time
from collections.abc import AsyncIterator, Callable, Coroutine
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from homelab_fleet.api import worker_access
from homelab_fleet.api.app import create_app
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.runtime import Runtime
from homelab_fleet.core.service import ActionError
from homelab_fleet.domain.topology import FleetNode, LinuxHostConfig, T3EnvironmentConfig, TopologyGraph
from homelab_fleet.drivers import worker_github
from homelab_fleet.server import build_runtime

BASE = "/api/services/monitoring/worker-access"
LOGIN = f"{BASE}/worker-1/github"
OPERATOR = {"Remote-User": "jo", "Remote-Groups": "fleet-operator", "X-Fleet-Action": "github-login"}
CODE = "A1BC-DE23"


def host(node_id: str, *, worker: bool = True) -> FleetNode:
    return FleetNode(
        id=node_id,
        label=f"Label {node_id}",
        profile_id="ubuntu-t3-worker" if worker else "ubuntu-server-base",
        config=LinuxHostConfig(hostname=node_id, management_ip="192.0.2.10"),
    )


async def commit(runtime: Runtime, *nodes: FleetNode) -> None:
    await runtime.db.kv_put("topology", "committed", TopologyGraph(nodes=list(nodes)).model_dump(mode="json"))


@pytest.fixture
async def fleet(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[tuple[Runtime, httpx.AsyncClient]]:
    monkeypatch.setenv("HOMELAB_FLEET_WORKER_SSH_DIR", str(tmp_path))
    (tmp_path / "worker-1.conf").touch()
    # Fail closed if a test forgets to supply its own simulation.
    monkeypatch.setattr(worker_github, "probe", AsyncMock(return_value="sign_in_required"))
    monkeypatch.setattr(worker_github, "login", AsyncMock(return_value=False))
    runtime = build_runtime(DataPaths(tmp_path / "db"))
    app = create_app(runtime, trusted_proxies=["127.0.0.1"], allow_local_operator=False)
    async with app.router.lifespan_context(app):
        await commit(runtime, host("worker-1"))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1") as client:
            yield runtime, client


type Fleet = tuple[Runtime, httpx.AsyncClient]


async def test_only_live_committed_workers_and_pinned_destinations(
    fleet: Fleet,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, client = fleet
    linked = host("linked", worker=False)
    profile = host("arcus", worker=False)
    assert isinstance(profile.config, LinuxHostConfig)
    profile.config.arcus_profile = "server-worker"
    await commit(
        runtime,
        host("ordinary", worker=False),
        host("worker-1"),
        host("worker-2"),
        host("retired").model_copy(update={"lifecycle": "decommissioned"}),
        host("future").model_copy(update={"lifecycle": "planned"}),
        profile,
        linked,
        FleetNode(id="t3", label="T3", config=T3EnvironmentConfig(host_node_id=linked.id, environment_label="test")),
    )
    (tmp_path / "ordinary.conf").touch()
    probe = AsyncMock(return_value="ready")
    monkeypatch.setattr(worker_github, "probe", probe)
    assert (await client.get(BASE)).status_code == 401
    responses = await asyncio.gather(*(client.get(BASE, headers={"Remote-User": "reader"}) for _ in range(3)))
    for response in responses:
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["can_login"] is False
        assert [(row["node_id"], row["status"]) for row in response.json()["workers"]] == [
            ("arcus", "not_configured"),
            ("linked", "not_configured"),
            ("worker-1", "ready"),
            ("worker-2", "not_configured"),
        ]
    probe.assert_awaited_once_with(tmp_path / "worker-1.conf", "worker-1")
    for key in ["ordinary", "retired", "future", "unknown"]:
        assert (await client.post(f"{BASE}/{key}/github", headers=OPERATOR)).status_code == 404
    assert (await client.post(f"{BASE}/worker-2/github", headers=OPERATOR)).status_code == 409
    assert (await client.post(LOGIN, headers=OPERATOR)).status_code == 409
    (tmp_path / "worker-1.conf").unlink()
    assert (await client.get(BASE, headers=OPERATOR)).json()["workers"][2]["status"] == "not_configured"


@pytest.mark.parametrize("method", ["POST", "DELETE"])
async def test_interactive_actions_require_operator_and_same_origin(fleet: Fleet, method: str) -> None:
    _, client = fleet
    for headers in [
        {"Remote-User": "jo", "Remote-Groups": "admins"},
        {**OPERATOR, "Remote-Groups": "fleet-apply-safe"},
        {**OPERATOR, "Origin": "https://other.example"},
        {**OPERATOR, "X-Fleet-Action": "other"},
    ]:
        assert (await client.request(method, LOGIN, headers=headers)).status_code == 403


async def test_code_is_private_and_only_owner_can_cancel(fleet: Fleet, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, client = fleet
    cancelled = asyncio.Event()

    async def login(config: Path, node_id: str, on_code: Callable[[str], None]) -> bool:
        on_code(CODE)
        try:
            await asyncio.Future[None]()
        finally:
            cancelled.set()
        return False

    monkeypatch.setattr(worker_github, "login", login)
    response = await client.post(LOGIN, headers=OPERATOR)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["user_code"] == CODE
    assert time.time() < response.json()["expires_at"] <= time.time() + 900
    attempt = response.json()["attempt_id"]
    owner = {**OPERATOR, "X-Fleet-Attempt": attempt}
    other = {**owner, "Remote-User": "sam"}
    for caller, cancel in [(OPERATOR, True), (other, False), ({"Remote-User": "jo"}, False)]:
        report = await client.get(BASE, headers=caller)
        assert CODE not in report.text
        assert report.json()["workers"][0] == {
            "label": "Label worker-1",
            "node_id": "worker-1",
            "status": "pending",
            "attempt_id": attempt if cancel else None,
        }
    assert (await client.post(LOGIN, headers=other)).status_code == 409
    assert (await client.delete(LOGIN, headers=other)).status_code == 404
    assert (await client.delete(LOGIN, headers=OPERATOR)).status_code == 404
    assert (await client.delete(LOGIN, headers=owner)).status_code == 204
    assert cancelled.is_set()
    assert (await client.get(BASE, headers=OPERATOR)).json()["workers"][0]["status"] == "sign_in_required"
    replacement = (await client.post(LOGIN, headers=OPERATOR)).json()["attempt_id"]
    assert replacement != attempt
    assert (await client.delete(LOGIN, headers=owner)).status_code == 404
    assert (await client.get(BASE, headers=OPERATOR)).json()["workers"][0]["attempt_id"] == replacement
    assert (await client.delete(LOGIN, headers={**owner, "X-Fleet-Attempt": replacement})).status_code == 204
    assert CODE not in str(runtime.states.snapshots())
    audit = await runtime.db.list_audit()
    assert CODE not in str(audit)
    assert {e.outcome for e in audit if e.action == "monitoring.github_login"} == {"started", "cancelled"}


async def test_success_requires_a_fresh_probe_and_can_expire(fleet: Fleet, monkeypatch: pytest.MonkeyPatch) -> None:
    _, client = fleet

    async def login(config: Path, node_id: str, on_code: Callable[[str], None]) -> bool:
        on_code(CODE)
        return True

    monkeypatch.setattr(worker_github, "login", login)
    probe = AsyncMock(side_effect=["sign_in_required", "ready", "sign_in_required"])
    monkeypatch.setattr(worker_github, "probe", probe)
    assert (await client.post(LOGIN, headers=OPERATOR)).status_code == 200
    assert (await client.get(BASE, headers=OPERATOR)).json()["workers"][0]["status"] == "ready"
    monkeypatch.setattr(worker_access, "monotonic", lambda: time.monotonic() + 60)
    assert (await client.get(BASE, headers=OPERATOR)).json()["workers"][0]["status"] == "sign_in_required"


async def test_no_code_or_hung_login_returns_safe_error_and_can_retry(
    fleet: Fleet, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, client = fleet
    assert (await client.post(LOGIN, headers=OPERATOR)).status_code == 502
    assert (await client.get(BASE, headers=OPERATOR)).json()["workers"][0]["status"] == "failed"

    async def hung(config: Path, node_id: str, on_code: Callable[[str], None]) -> bool:
        return await asyncio.Future[bool]()

    monkeypatch.setattr(worker_github, "login", hung)
    monkeypatch.setattr(worker_access, "_START_TIMEOUT", 0.1)
    assert (await client.post(LOGIN, headers=OPERATOR)).status_code == 504
    assert (await client.delete(LOGIN, headers=OPERATOR)).status_code == 404


async def test_start_rechecks_membership_and_shutdown_reaps_pending_tasks(
    fleet: Fleet,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, _ = fleet
    manager = worker_access.WorkerAccessManager(runtime)

    async def remove(config: Path, node_id: str) -> str:
        await commit(runtime)
        return "sign_in_required"

    monkeypatch.setattr(worker_github, "probe", remove)
    with pytest.raises(ActionError, match="changed"):
        await manager.start("worker-1", "operator")
    await commit(runtime, host("worker-1"))
    monkeypatch.setattr(worker_github, "probe", AsyncMock(return_value="sign_in_required"))

    async def wait(config: Path, node_id: str, on_code: Callable[[str], None]) -> bool:
        on_code(CODE)
        return await asyncio.Future[bool]()

    monkeypatch.setattr(worker_github, "login", wait)
    await manager.start("worker-1", "operator")
    await manager.close()
    assert not manager.logins


async def test_cancellation_before_worker_launch_releases_slot(fleet: Fleet, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, _ = fleet
    manager = worker_access.WorkerAccessManager(runtime)
    launch = asyncio.create_task

    def cancel_immediately(coro: Coroutine[object, object, bool]) -> asyncio.Task[bool]:
        task = launch(coro)
        task.cancel()
        return task

    with monkeypatch.context() as patch:
        patch.setattr(worker_access, "create_task", cancel_immediately)
        with pytest.raises(ActionError, match="could not start"):
            await manager.start("worker-1", "operator")
    assert not manager.logins
    with pytest.raises(ActionError, match="could not start"):
        await manager.start("worker-1", "operator")


async def test_disconnected_cancellation_cannot_interrupt_remote_cleanup(
    fleet: Fleet,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, _ = fleet
    manager = worker_access.WorkerAccessManager(runtime)
    cleaning = asyncio.Event()
    release = asyncio.Event()
    reaped = asyncio.Event()

    async def login(config: Path, node_id: str, on_code: Callable[[str], None]) -> bool:
        on_code(CODE)
        try:
            return await asyncio.Future[bool]()
        finally:
            cleaning.set()
            await release.wait()
            reaped.set()

    monkeypatch.setattr(worker_github, "login", login)
    prompt = await manager.start("worker-1", "jo")
    request = asyncio.create_task(manager.cancel("worker-1", "jo", prompt.attempt_id))
    try:
        await asyncio.wait_for(cleaning.wait(), 2)
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await request
        assert "worker-1" in manager.logins
        with pytest.raises(ActionError, match="pending"):
            await manager.start("worker-1", "jo")
    finally:
        release.set()
        await manager.close()
    assert reaped.is_set()
    assert not manager.logins


async def test_proxied_login_requires_https_but_direct_loopback_is_allowed(fleet: Fleet) -> None:
    runtime, client = fleet
    insecure = {**OPERATOR, "X-Forwarded-Proto": "http"}
    assert not (await client.get(BASE, headers=insecure)).json()["can_login"]
    assert (await client.post(LOGIN, headers=insecure)).status_code == 403
    assert (await client.delete(LOGIN, headers=insecure)).status_code == 403
    assert (await client.get(BASE, headers={**OPERATOR, "X-Forwarded-Proto": "https"})).json()["can_login"]
    direct = create_app(runtime)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=direct), base_url="http://127.0.0.1") as local:
        assert (await local.get(BASE)).json()["can_login"]


async def test_local_operator_and_sso_user_named_local_do_not_share_a_login(
    fleet: Fleet,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, _ = fleet

    async def login(config: Path, node_id: str, on_code: Callable[[str], None]) -> bool:
        on_code(CODE)
        return await asyncio.Future[bool]()

    monkeypatch.setattr(worker_github, "login", login)
    app = create_app(runtime, trusted_proxies=["192.0.2.5"])
    proxy = httpx.ASGITransport(app=app, client=("192.0.2.5", 12345))
    async with (
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as local,
        httpx.AsyncClient(transport=proxy, base_url="https://127.0.0.1") as proxied,
    ):
        attempt = (await local.post(LOGIN, headers=OPERATOR)).json()["attempt_id"]
        headers = {**OPERATOR, "X-Fleet-Attempt": attempt, "Remote-User": "local"}
        try:
            report = (await proxied.get(BASE, headers=headers)).json()
            assert report["can_login"]
            assert report["workers"][0]["attempt_id"] is None
            assert (await proxied.delete(LOGIN, headers=headers)).status_code == 404
        finally:
            assert (await local.delete(LOGIN, headers=headers)).status_code == 204


async def test_manual_refresh_rechecks_without_waiting_for_cache(fleet: Fleet, monkeypatch: pytest.MonkeyPatch) -> None:
    _, client = fleet
    probe = AsyncMock(side_effect=["unavailable", "ready"])
    # A coarse clock can give the cached check and the refresh the same time.
    monkeypatch.setattr(worker_access, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(worker_github, "probe", probe)
    for url, expected in [(BASE, "unavailable"), (BASE, "unavailable"), (BASE + "?refresh=true", "ready")]:
        assert (await client.get(url, headers=OPERATOR)).json()["workers"][0]["status"] == expected
    assert probe.await_count == 2


async def test_cancel_during_terminal_audit_preserves_completed_outcome(
    fleet: Fleet, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime, _ = fleet
    manager = worker_access.WorkerAccessManager(runtime)
    auditing = asyncio.Event()
    release = asyncio.Event()
    written: list[str] = []

    async def audit(node_id: str, actor: str, outcome: str) -> None:
        if outcome != "started":
            auditing.set()
            await release.wait()
        written.append(outcome)

    async def login(config: Path, node_id: str, on_code: Callable[[str], None]) -> bool:
        on_code(CODE)
        return True

    monkeypatch.setattr(worker_github, "login", login)
    monkeypatch.setattr(worker_github, "probe", AsyncMock(side_effect=["sign_in_required", "ready"]))
    monkeypatch.setattr(manager, "_audit", audit)
    prompt = await manager.start("worker-1", "jo")
    try:
        await asyncio.wait_for(auditing.wait(), 2)
        with pytest.raises(ActionError, match="no sign-in"):
            await manager.cancel("worker-1", "jo", prompt.attempt_id)
    finally:
        release.set()
        await manager.close()
    assert written == ["started", "ok"]
