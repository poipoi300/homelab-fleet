"""Synthetic Forge Dashboard v1 snapshots exercised through inventory scan."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import JsonValue, ValidationError

from homelab_fleet.api.app import create_app
from homelab_fleet.cli import main
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import NoInput
from homelab_fleet.domain.topology import SecretRef
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.brain import AppServiceDriver
from homelab_fleet.drivers.protocol import DriverContext, LiveDriverRegistry
from homelab_fleet.drivers.secret_resolver import DictSecretResolver, RuntimeSecretResolver, SecretResolver, SecretValue
from homelab_fleet.server import build_runtime
from homelab_fleet.services import inventory as inventory_module
from homelab_fleet.services.dashboard import DashboardService, DashboardState, ServiceCard
from homelab_fleet.services.inventory import InventoryConfig, InventoryService, InventoryState
from homelab_fleet.services.topology import TopologyService

TOKEN = "fixture-bearer-y2Nw4R7x"
SHA = "0123456789abcdef0123456789abcdef01234567"
ORIGIN = "github.com/example/demo"


def project(
    project_id: str = "demo", *, origin: str | None = ORIGIN, port: int | None = 41234, head_sha: str = SHA
) -> dict[str, JsonValue]:
    return {
        "id": project_id,
        "git": {"canonical_origin": origin, "branch": "main", "head_sha": head_sha},
        "gates": {"checks_result": "passing", "checks_passed": 1, "checks_total": 1},
        "services": [{"id": "api", "state": "running", "owner": "dashboard", "port": port}],
        "deployments": [{"id": "sso-app", "health": "down", "status_code": 302}],
    }


def snapshot(
    *projects: dict[str, JsonValue],
    generated_at: float = 1_800_000_000,
    machine: str = "worker-synth",
) -> dict[str, JsonValue]:
    return {
        "schema_version": 1,
        "machine": machine,
        "generated_at": generated_at,
        "loaded": True,
        "truncated": False,
        "totals": {"projects": len(projects), "failing": 0, "running_services": 1, "deployments_down": 1},
        "projects": list(projects),
    }


def inventory_config(*workers: str) -> InventoryConfig:
    return InventoryConfig.model_validate(
        {
            "forge_workers": {
                worker: {
                    "base_url": f"https://{worker}.example.test:41234",
                    "bearer_token": {"provider": "env", "ref": "SYNTHETIC_FORGE_TOKEN"},
                }
                for worker in workers
            }
        }
    )


@asynccontextmanager
async def fleet(
    path: Path,
    handler: Callable[[httpx.Request], Awaitable[httpx.Response]],
    *worker_ids: str,
    timeout_s: float = 2.0,
    secrets: SecretResolver | None = None,
    token: str = TOKEN,
) -> AsyncIterator[tuple[InventoryService, DashboardService, TopologyService]]:
    async def transport(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET" and request.url.path == "/api/fleet/snapshot"
        assert request.headers["Authorization"] == f"Bearer {token}"
        return await handler(request)

    def client(timeout: float, verify: bool) -> httpx.AsyncClient:
        assert verify
        return httpx.AsyncClient(transport=httpx.MockTransport(transport), timeout=timeout, follow_redirects=True)

    runtime = build_runtime(
        DataPaths(path),
        driver_context=DriverContext(
            secrets=secrets or DictSecretResolver({"SYNTHETIC_FORGE_TOKEN": token}),
            http_client_factory=client,
            timeout_s=timeout_s,
        ),
    )
    inventory = runtime.services["inventory"]
    dashboard = runtime.services["dashboard"]
    topology = runtime.services["topology"]
    assert isinstance(inventory, InventoryService)
    assert isinstance(dashboard, DashboardService)
    assert isinstance(topology, TopologyService)
    inventory.config = inventory_config(*worker_ids)
    await runtime.start()
    try:
        yield inventory, dashboard, topology
    finally:
        await runtime.stop()


async def test_scan_groups_checkouts_by_origin_and_keeps_worker_identity(tmp_path: Path) -> None:
    rows = {
        "worker-a": snapshot(project(), project("demo-local", origin=None), project("demo-2")),
        "worker-b": snapshot(project(port=42100), project("demo-local", origin=None)),
        "worker-c": snapshot(project(origin="github.com/fork/demo")),
    }

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=rows[request.url.host.split(".")[0]])

    async with fleet(tmp_path, handler, *rows) as (inventory, dashboard, topology):
        before = topology.state.model_dump()
        state = await inventory.scan(NoInput())
        [group, fork, local_a, local_b] = state.forge.projects
        assert group.canonical_origin == ORIGIN
        assert [(item.worker_id, item.project.id) for item in group.checkouts] == [
            ("worker-a", "demo"),
            ("worker-a", "demo-2"),
            ("worker-b", "demo"),
        ]
        observed = group.checkouts[0].project
        assert observed.git is not None
        assert observed.git.branch == "main" and observed.git.head_sha == SHA
        assert observed.gates.checks_result == "passing"
        assert observed.services[0].owner == "dashboard" and observed.services[0].port == 41234
        assert observed.deployments[0].health == "down" and observed.deployments[0].status_code == 302
        assert fork.canonical_origin == "github.com/fork/demo"
        assert local_a.canonical_origin is None and local_b.canonical_origin is None
        assert local_a.checkouts[0].worker_id != local_b.checkouts[0].worker_id
        assert [worker.machine for worker in state.forge.workers] == ["worker-synth"] * 3
        assert dashboard.state.forge == state.forge
        assert topology.state.model_dump() == before


def test_fleet_api_combines_forge_checkouts_and_hosted_revisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    origin = "github.com/example/sillytavern"
    upstream = "fedcba9876543210fedcba9876543210fedcba98"
    metadata = tmp_path / "deployed-revisions.json"
    tokens = {"worker-a": "fixture-bearer-worker-a", "worker-b": "fixture-bearer-worker-b"}
    workers = {
        "worker-a": snapshot(project("checkout-a", origin=origin), machine="forge-a"),
        "worker-b": snapshot(project("checkout-b", origin=origin, port=42100, head_sha=upstream), machine="forge-b"),
    }
    app_online = True

    def local_observation(node_id: str) -> NodeObservation:
        return NodeObservation(node_id=node_id, status="online", observed_at=1_800_000_000)

    monkeypatch.setattr(inventory_module, "observe_local_host", local_observation)

    async def transport(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        if request.url.path == "/api/fleet/snapshot":
            worker = request.url.host.removesuffix(".example.test")
            assert request.url.scheme == "https" and request.headers["Authorization"] == f"Bearer {tokens[worker]}"
            if worker not in workers:
                raise httpx.ConnectError("synthetic worker outage", request=request)
            return httpx.Response(200, json=workers[worker])
        assert "Authorization" not in request.headers
        if str(request.url) == "http://127.0.0.1:8760/api/health":
            return httpx.Response(200)
        assert str(request.url) == "http://sillytavern.internal/"
        if not app_online:
            raise httpx.ConnectError("synthetic workload outage", request=request)
        return httpx.Response(200)

    def client_factory(timeout: float, _verify: bool) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(transport), timeout=timeout)

    def publish(deployed_sha: str, completed_at: str) -> None:
        assert (
            main(
                [
                    "record-deployed-revision",
                    "--output",
                    str(metadata),
                    "--host-node-id",
                    "brain-1",
                    "--compose-service",
                    "sillytavern",
                    "--deployed-sha",
                    deployed_sha,
                    "--built-at",
                    completed_at,
                    "--upstream-sha",
                    upstream,
                ]
            )
            == 0
        )

    runtime = build_runtime(
        DataPaths(tmp_path / "fleet-db"),
        driver_registry=LiveDriverRegistry((AppServiceDriver(),)),
        driver_context=DriverContext(
            secrets=DictSecretResolver({f"FORGE_TEST_{worker[-1].upper()}": token for worker, token in tokens.items()}),
            http_client_factory=client_factory,
            user_bus_available=False,
        ),
    )
    app = create_app(runtime)
    publish(SHA, "2026-12-16T11:58:00Z")
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        topology_path = "/api/services/topology/state"
        before = client.get(topology_path).raise_for_status().json()["state"]["committed"]
        dns_edge = next(edge for edge in before["edges"] if edge["id"] == "dns-sillytavern")
        assert dns_edge["data"]["fqdn"] == "sillytavern.internal"
        assert dns_edge["data"]["record_type"] == "CNAME" and dns_edge["data"]["target_host"] == "brain-1.home.arpa"
        client.put(
            "/api/services/inventory/config",
            json={
                "local_host_node_id": "brain-1",
                "enable_remote_probes": True,
                "deployed_revisions_path": str(metadata),
                "forge_workers": {
                    worker: {
                        "base_url": f"https://{worker}.example.test:41234",
                        "bearer_token": {"provider": "env", "ref": f"FORGE_TEST_{worker[-1].upper()}"},
                    }
                    for worker in workers
                },
            },
        ).raise_for_status()

        def scan() -> tuple[InventoryState, ServiceCard]:
            client.post("/api/services/inventory/actions/scan", json={}).raise_for_status()
            inventory_response = client.get("/api/services/inventory/state").raise_for_status()
            dashboard_response = client.get("/api/services/dashboard/state").raise_for_status()
            assert all(
                token not in reply.text
                for token in tokens.values()
                for reply in (inventory_response, dashboard_response)
            )
            inventory = InventoryState.model_validate(inventory_response.json()["state"])
            dashboard = DashboardState.model_validate(dashboard_response.json()["state"])
            assert dashboard.forge == inventory.forge
            card = next(card for card in dashboard.cards if card.node_id == "sillytavern-app")
            assert card.launch_url == "http://sillytavern.internal" and card.runtime == "docker"
            assert card.status_source == "observed" and inventory.node_observations[card.node_id].status == card.status
            assert inventory.deployed_revisions == [card.deployed_revision]
            assert client.get(topology_path).raise_for_status().json()["state"]["committed"] == before
            return inventory, card

        fresh, healthy = scan()
        assert healthy.status == "online" and healthy.deployed_revision is not None
        assert healthy.deployed_revision.status == "stale"
        assert (healthy.deployed_revision.deployed_sha, healthy.deployed_revision.target_sha) == (SHA, upstream)
        assert all(worker.error is None and worker.stale_at is not None for worker in fresh.forge.workers)
        [group] = fresh.forge.projects
        assert group.canonical_origin == origin
        [first, second] = group.checkouts
        assert (first.worker_id, first.project.id, first.project.services[0].port) == ("worker-a", "checkout-a", 41234)
        assert (second.worker_id, second.project.id, second.project.services[0].port) == (
            "worker-b",
            "checkout-b",
            42100,
        )

        del workers["worker-b"]
        workers["worker-a"] = snapshot(
            project("checkout-a", origin=origin, port=42700), generated_at=1_800_000_001, machine="forge-a"
        )
        app_online = False
        stale, offline = scan()
        assert offline.status == "offline" and offline.deployed_revision == healthy.deployed_revision
        [group] = stale.forge.projects
        assert group.canonical_origin == origin
        assert group.checkouts[0].project.services[0].port == 42700 and group.checkouts[1] == second
        assert stale.forge.workers[0].error is None and stale.forge.workers[0].generated_at == 1_800_000_001
        assert stale.forge.workers[1] == fresh.forge.workers[1].model_copy(update={"error": "http"})

        publish(upstream, "2026-12-16T12:05:00Z")
        _, current = scan()
        assert current.status == "offline" and current.deployed_revision is not None
        assert current.deployed_revision.status == "current"
        assert (current.deployed_revision.deployed_sha, current.deployed_revision.target_sha) == (upstream, upstream)


class PausedBody(httpx.AsyncByteStream):
    def __init__(self) -> None:
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"{"
        await asyncio.Event().wait()

    async def aclose(self) -> None:
        self.closed = True


async def test_scan_and_sampler_replace_ports_and_keep_last_snapshot_after_timeout(tmp_path: Path) -> None:
    body = PausedBody()
    failed = project()
    failed["services"] = [{"id": "api", "state": "build failed", "owner": "none", "port": None}]
    responses = iter(
        [
            httpx.Response(200, json=snapshot(project())),
            httpx.Response(200, json=snapshot(project(port=42222), generated_at=1_800_000_001)),
            httpx.Response(200, stream=body),
            httpx.Response(200, json=snapshot(project(port=45555))),
            httpx.Response(200, json=snapshot(failed, generated_at=1_800_000_002)),
            httpx.Response(200, json=snapshot(generated_at=1_800_000_003)),
        ]
    )

    async def handler(_request: httpx.Request) -> httpx.Response:
        return next(responses)

    async with fleet(tmp_path, handler, "worker-a", timeout_s=0.05) as (inventory, dashboard, topology):
        before = topology.state.model_dump()
        await inventory.scan(NoInput())
        await inventory._sample_once()
        fresh = inventory.state.forge
        assert fresh.projects[0].checkouts[0].project.services[0].port == 42222
        assert fresh.workers[0].stale_at == pytest.approx((fresh.workers[0].observed_at or 0) + 60)

        expired = (await asyncio.wait_for(inventory.scan(NoInput()), 3)).forge
        assert body.closed
        assert expired.workers[0].error == "timeout"
        assert expired.workers[0].observed_at == fresh.workers[0].observed_at
        assert expired.workers[0].machine == "worker-synth"
        assert expired.projects == fresh.projects and dashboard.state.forge == expired

        older = (await inventory.scan(NoInput())).forge
        assert older.projects == fresh.projects and older.workers[0].error == "older"
        build_failed = (await inventory.scan(NoInput())).forge
        [service] = dashboard.state.forge.projects[0].checkouts[0].project.services
        assert build_failed.workers[0].error is None and service.state == "build failed" and service.port is None
        recovered = (await inventory.scan(NoInput())).forge
        assert recovered.projects == [] and recovered.workers[0].error is None
        assert dashboard.state.forge == recovered
        assert topology.state.model_dump() == before


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"schema_version": 0}, "schema"),
        ({"schema_version": 2}, "schema"),
        ({"loaded": False}, "incomplete"),
        ({"truncated": True}, "incomplete"),
        ({"totals": {"projects": 2}}, "incomplete"),
        ({"projects": [project(), project()], "totals": {"projects": 2}}, "invalid"),
        ({"machine": TOKEN}, "invalid"),
        ({"machine": "/synthetic/local/checkout"}, "invalid"),
        ({"machine": "C:\\synthetic\\local\\checkout"}, "invalid"),
        ({"machine": "Builder (/synthetic/local/checkout)"}, "invalid"),
        ({"generated_at": "1800000001"}, "invalid"),
        ({"projects": [{**project(), "git": {"branch": "../demo"}}]}, "invalid"),
    ],
)
async def test_incompatible_or_unsafe_replies_leave_the_last_snapshot_visible(
    tmp_path: Path, overrides: dict[str, JsonValue], error: str, caplog: pytest.LogCaptureFixture
) -> None:
    replies = iter([snapshot(project()), {**snapshot(project(port=45678)), **overrides}])

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=next(replies))

    async with fleet(tmp_path, handler, "worker-a") as (inventory, dashboard, _topology):
        fresh = (await inventory.scan(NoInput())).forge
        stale = (await inventory.scan(NoInput())).forge
        assert fresh.projects == stale.projects and stale.workers[0].error == error
        assert stale.workers[0].observed_at == fresh.workers[0].observed_at
        assert stale.workers[0].machine == "worker-synth" and dashboard.state.forge == stale
        published = stale.model_dump_json() + dashboard.state.model_dump_json() + caplog.text
        assert TOKEN not in published and "/synthetic/local/checkout" not in published


async def test_redacts_undeclared_data_and_leaves_unsafe_origins_ungrouped(tmp_path: Path) -> None:
    repo = project(origin=f"https://name:{TOKEN}@github.com/example/demo.git")
    repo["path"] = "/synthetic/local/checkout"
    repo["secret"] = TOKEN
    repo["services"] = [{"id": "api", "state": "stopped", "port": 41234, "log": TOKEN}]

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=snapshot(
                repo, project("other", origin="github.com/../demo"), project("profile", origin="github.com/example")
            ),
        )

    async with fleet(tmp_path, handler, "worker-a") as (inventory, dashboard, _topology):
        state = (await inventory.scan(NoInput())).forge
        assert [group.canonical_origin for group in state.projects] == [None, None, None]
        assert state.projects[0].checkouts[0].project.services[0].port is None
        published = state.model_dump_json() + dashboard.state.model_dump_json()
        assert TOKEN not in published and "/synthetic/local/checkout" not in published


async def test_v1_preserves_gitless_projects_machine_labels_and_self_hosted_origins(tmp_path: Path) -> None:
    projects = [
        project("ssh", origin="git.lan:2222/Team/App"),
        project("v6", origin="[fd00::5]/team/demo"),
        project("simple", origin="gitea/team/demo"),
        project("account-only", origin="github.com/example"),
        project("gitless"),
        project("omitted-git"),
    ]
    projects[0]["git"] = {"canonical_origin": "git.lan:2222/Team/App", "branch": "feature/demo", "head_sha": SHA}
    projects[-2]["git"] = None
    del projects[-1]["git"]

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={**snapshot(*projects), "machine": "Builder's Lab (West)"})

    async with fleet(tmp_path, handler, "worker-a", "worker-b") as (inventory, _dashboard, _topology):
        observed = (await inventory.scan(NoInput())).forge
        assert {worker.machine for worker in observed.workers} == {"Builder's Lab (West)"}
        assert all(worker.error is None for worker in observed.workers)
        origin_groups = {
            group.canonical_origin: group.checkouts for group in observed.projects if group.canonical_origin
        }
        assert set(origin_groups) == {"git.lan:2222/Team/App", "[fd00::5]/team/demo", "gitea/team/demo"}
        assert all(len(checkouts) == 2 for checkouts in origin_groups.values())
        git = origin_groups["git.lan:2222/Team/App"][0].project.git
        assert git is not None and git.branch == "feature/demo"
        originless = [group.checkouts[0] for group in observed.projects if group.canonical_origin is None]
        assert sorted(item.project.id for item in originless) == [
            "account-only",
            "account-only",
            "gitless",
            "gitless",
            "omitted-git",
            "omitted-git",
        ]


@pytest.mark.parametrize("token", ["SCHEMA_VERSION", "fixture-y2Nw4R7x!K"])
async def test_bearer_only_rejects_echo_in_projected_values(tmp_path: Path, token: str) -> None:
    replies = iter([snapshot(), {**snapshot(), "machine": token}, {"schema_version": 0}])

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=next(replies))

    async with fleet(tmp_path, handler, "worker-a", token=token) as (inventory, dashboard, _topology):
        fresh = (await inventory.scan(NoInput())).forge
        assert fresh.workers[0].error is None and fresh.workers[0].machine == "worker-synth"
        stale = (await inventory.scan(NoInput())).forge
        assert stale.workers[0].error == "invalid" and stale.workers[0].machine == "worker-synth"
        assert token not in dashboard.state.forge.model_dump_json()
        legacy = (await inventory.scan(NoInput())).forge
        assert legacy.workers[0].error == "schema" and legacy.workers[0].machine == "worker-synth"


async def test_poll_deadline_also_reaps_a_paused_credential_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def paused() -> tuple[bytes, bytes]:
        await asyncio.Event().wait()
        raise AssertionError("credential lookup should be cancelled")

    proc = Mock(returncode=None, communicate=AsyncMock(side_effect=paused), wait=AsyncMock(return_value=-9))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))

    async def handler(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("missing credential should prevent a request")

    async with fleet(tmp_path, handler, "worker-a", timeout_s=0.05, secrets=RuntimeSecretResolver()) as (
        inventory,
        _dashboard,
        _topology,
    ):
        cfg = inventory.config.model_dump(mode="json")
        cfg["forge_workers"]["worker-a"]["bearer_token"] = {"provider": "keyring", "ref": "synthetic-lookup"}
        inventory.config = InventoryConfig.model_validate(cfg)
        result = (await asyncio.wait_for(inventory.scan(NoInput()), 3)).forge
        assert result.workers[0].error == "timeout"
        proc.kill.assert_called_once()
        proc.wait.assert_awaited_once()


async def test_adding_an_enrollment_does_not_drop_an_unchanged_workers_result(tmp_path: Path) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()

    async def handler(_request: httpx.Request) -> httpx.Response:
        entered.set()
        await release.wait()
        return httpx.Response(200, json=snapshot(project()))

    async with fleet(tmp_path, handler, "worker-a") as (inventory, dashboard, _topology):
        pending = asyncio.create_task(inventory.scan(NoInput()))
        await asyncio.wait_for(entered.wait(), 2)
        previous = inventory.config
        inventory.config = inventory_config("worker-a", "worker-b")
        await inventory.on_config_changed(previous)
        release.set()
        observed = (await pending).forge
        assert observed.workers[0].machine == "worker-synth" and observed.workers[1].observed_at is None
        assert observed.projects[0].checkouts[0].worker_id == "worker-a"
        assert dashboard.state.forge == observed


async def test_redirects_transport_errors_and_oversized_bodies_publish_fixed_errors(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    replies = iter([302, 401, 503, 200, 0])

    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "worker-a.example.test"
        status = next(replies)
        if status == 0:
            raise httpx.ConnectError(TOKEN, request=request)
        return httpx.Response(
            status,
            headers={"Location": f"https://redirect.example.test/{TOKEN}"},
            content=b"0" * (4 * 1024 * 1024 + 1) if status == 200 else TOKEN.encode(),
        )

    async with fleet(tmp_path, handler, "worker-a") as (inventory, dashboard, _topology):
        for error in ("http", "credentials", "http", "invalid", "http"):
            observed = (await inventory.scan(NoInput())).forge
            assert observed.workers[0].error == error and observed.projects == []
            assert TOKEN not in observed.model_dump_json() + dashboard.state.model_dump_json() + caplog.text


@pytest.mark.parametrize("while_resolving", [True, False])
async def test_removal_during_poll_cannot_send_or_publish_after_enrollment_changes(
    tmp_path: Path, while_resolving: bool
) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    requests = 0

    class PausedResolver(DictSecretResolver):
        async def resolve(self, ref: SecretRef) -> SecretValue:
            entered.set()
            await release.wait()
            return await super().resolve(ref)

    async def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        entered.set()
        await release.wait()
        return httpx.Response(200, json=snapshot(project()))

    resolver = PausedResolver({"SYNTHETIC_FORGE_TOKEN": TOKEN}) if while_resolving else None
    async with fleet(tmp_path, handler, "worker-a", secrets=resolver) as (inventory, dashboard, _topology):
        pending = asyncio.create_task(inventory.scan(NoInput()))
        await asyncio.wait_for(entered.wait(), 2)
        previous = inventory.config
        inventory.config = InventoryConfig()
        release.set()
        await pending
        await inventory.on_config_changed(previous)
        assert requests == (0 if while_resolving else 1)
        assert inventory.state.forge.workers == [] and dashboard.state.forge.projects == []


def test_existing_config_and_states_load_without_snapshot_fields() -> None:
    assert InventoryConfig.model_validate({"local_host_node_id": "legacy"}).forge_workers == {}
    assert InventoryState.model_validate({"scan_warnings": []}).forge.workers == []


@pytest.mark.parametrize(
    "url",
    [
        "http://worker.example.test",
        "https://user:password@worker.example.test",
        "https://worker.example.test/path",
        "https://worker.example.test/?query",
        "https://worker.example.test/#fragment",
    ],
)
def test_snapshot_enrollment_rejects_unsafe_base_urls(url: str) -> None:
    with pytest.raises(ValidationError, match="HTTPS origin"):
        InventoryConfig.model_validate(
            {
                "forge_workers": {
                    "worker": {"base_url": url, "bearer_token": {"provider": "env", "ref": "SYNTHETIC_FORGE_TOKEN"}}
                }
            }
        )
